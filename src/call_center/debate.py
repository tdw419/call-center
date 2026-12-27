"""Ranked 1:1 Debate Arena & Ladder engine.

Provides:
  - Skill levels & points progression with upset ("punch-up") bonuses so
    winning a debate unlocks challenging the next level or a higher-points opponent.
  - Curated debate motion selection from shared topic tags.
  - Pluggable DebateJudgeGateway (deterministic heuristic stub for dev/tests,
    OpenAI-compatible HTTP LLM adapter for production).
  - Atomic debate settlement (concession or AI judge) updating debate_matches
    and debate_profiles inside a single PostgreSQL transaction.
"""

from __future__ import annotations

from dataclasses import dataclass, field
import json
import re
from typing import Any, Literal, Protocol
from uuid import UUID

import asyncpg
import httpx

from call_center.config import Settings

DebateSide = Literal["pro", "con"]
DebateWinner = Literal["pro", "con", "draw"]

# (level, name, min_points)
DEBATE_LEVELS: tuple[tuple[int, str, int], ...] = (
    (1, "Novice", 0),
    (2, "Contender", 100),
    (3, "Advocate", 250),
    (4, "Rhetorician", 500),
    (5, "Grandmaster", 1000),
)

DEBATE_MOTIONS: dict[str, tuple[str, ...]] = {
    "technology": (
        "Frontier AI models should be open-weight by default.",
        "Social media algorithms should be legally required to offer chronological feeds by default.",
        "Autonomous vehicles will save more lives than they endanger within ten years.",
    ),
    "philosophy": (
        "Free will is compatible with a deterministic universe.",
        "Moral progress is objective rather than merely cultural convention.",
        "Privacy is more fundamental to liberty than transparency.",
    ),
    "economics": (
        "A four-day workweek increases long-term national productivity.",
        "Universal basic income is superior to means-tested welfare programs.",
        "Remote work strengthens innovation more than in-person offices.",
    ),
    "science": (
        "Humanity should prioritize ocean exploration over crewed Mars missions.",
        "Nuclear fission is indispensable for reaching net-zero electricity.",
        "Gene editing in humans should be permitted for disease prevention.",
    ),
    "society": (
        "Smartphones should be banned in primary and secondary schools.",
        "Public transit should be fare-free in major metropolitan areas.",
        "Mandatory civic service improves democratic cohesion.",
    ),
    "education": (
        "Standardized testing does more harm than good in university admissions.",
        "AI tutors should become a core part of public school curricula.",
    ),
    "general": (
        "Structured public debate is more valuable than consensus-building workshops.",
        "Long-term societal benefits justify short-term economic disruption.",
    ),
}


def level_for_points(points: int) -> int:
    lvl = 1
    for level_num, _name, threshold in DEBATE_LEVELS:
        if points >= threshold:
            lvl = level_num
    return lvl


def level_name(level: int) -> str:
    for level_num, name, _threshold in DEBATE_LEVELS:
        if level_num == level:
            return name
    return "Novice"


def next_level_points(points: int) -> int | None:
    for _level_num, _name, threshold in DEBATE_LEVELS:
        if threshold > points:
            return threshold
    return None


def pick_debate_motion(
    topics_a: list[str],
    topics_b: list[str],
    *,
    requested_motion: str | None = None,
    seed_int: int = 0,
) -> tuple[str, str]:
    """Select (topic, motion) preferring shared topics or an explicit motion."""
    if requested_motion and requested_motion.strip():
        topic = (topics_a[0] if topics_a else (topics_b[0] if topics_b else "general")).lower()
        return topic, requested_motion.strip()[:240]

    shared = [t.lower() for t in topics_a if t.lower() in {x.lower() for x in topics_b}]
    candidates = shared or [t.lower() for t in topics_a] or [t.lower() for t in topics_b]

    for topic in candidates:
        if topic in DEBATE_MOTIONS:
            bank = DEBATE_MOTIONS[topic]
            return topic, bank[abs(seed_int) % len(bank)]

    fallback_topic = candidates[0] if candidates else "general"
    bank = DEBATE_MOTIONS["general"]
    return fallback_topic, bank[abs(seed_int) % len(bank)]


def compute_match_points_delta(
    *,
    winner_points: int,
    loser_points: int,
    winner_new_streak: int,
    is_draw: bool = False,
) -> tuple[int, int]:
    """Return (winner_delta, loser_delta).

    Winning awards +25 base, plus an upset ("punch-up") bonus when beating a
    higher-points opponent, plus a streak bonus. Losing deducts 10 points (only
    5 if losing while punching up against a significantly stronger opponent).
    """
    if is_draw:
        return 5, 5

    upset_bonus = 0
    if loser_points > winner_points:
        upset_bonus = min(25, ((loser_points - winner_points) // 20) + 5)

    streak_bonus = 5 * min(max(0, winner_new_streak - 1), 4)
    winner_delta = 25 + upset_bonus

    winner_delta += streak_bonus
    loser_delta = -5 if winner_points < loser_points - 50 else -10
    return winner_delta, loser_delta


@dataclass(frozen=True)
class JudgeVerdict:
    winner_side: DebateWinner
    pro_score: int
    con_score: int
    rubric: dict[str, dict[str, int]]
    feedback_pro: str
    feedback_con: str
    reasoning: str
    provider: str
    raw_summary: dict[str, Any] = field(default_factory=dict)


class DebateJudge(Protocol):
    provider_name: str

    async def judge(
        self,
        *,
        motion: str,
        pro_arguments: list[dict[str, Any]],
        con_arguments: list[dict[str, Any]],
    ) -> JudgeVerdict:
        ...


_EVIDENCE_MARKERS = re.compile(
    r"\b(because|evidence|data|study|studies|research|therefore|thus|consequently|"
    r"example|for instance|statistically|empirical|historically|shows that|demonstrates)\b",
    re.IGNORECASE,
)
_REBUTTAL_MARKERS = re.compile(
    r"\b(however|although|counter|rebut|opponent|flaw|overlooks|contradicts|"
    r"even if|on the contrary|fails to|disagree|misses the point|whereas)\b",
    re.IGNORECASE,
)
_INCIVILITY_MARKERS = re.compile(
    r"\b(idiot|stupid|moron|shut up|dumb|loser|pathetic|trash)\b",
    re.IGNORECASE,
)


def _score_side_heuristic(
    args: list[dict[str, Any]],
    opponent_args: list[dict[str, Any]],
) -> tuple[int, dict[str, int], str]:
    if not args:
        return (
            0,
            {"clarity": 0, "evidence": 0, "rebuttal": 0, "civility": 10},
            "No arguments were submitted. Submit an opening claim, evidence, and rebuttal to score points.",
        )

    combined = " ".join(str(a.get("body", "")) for a in args).strip()
    words = re.findall(r"[A-Za-z0-9']+", combined)
    word_count = len(words)
    sentences = [s for s in re.split(r"[.!?]+", combined) if s.strip()]

    # Clarity (0-25): structured multi-sentence argument of reasonable length
    clarity = min(25, 6 + min(12, word_count // 6) + min(7, len(sentences) * 2))

    # Evidence & reasoning (0-30)
    ev_hits = len(_EVIDENCE_MARKERS.findall(combined))
    evidence = min(30, 5 + ev_hits * 6 + (4 if word_count >= 25 else 0))

    # Rebuttal & engagement (0-25): rebuttal phrasing + shared substantive keywords with opponent
    reb_hits = len(_REBUTTAL_MARKERS.findall(combined))
    opp_words = {
        w.lower()
        for w in re.findall(r"[A-Za-z]{5,}", " ".join(str(a.get("body", "")) for a in opponent_args))
    }
    my_words = {w.lower() for w in words if len(w) >= 5}
    overlap = len(opp_words & my_words)
    rebuttal = min(25, 4 + reb_hits * 6 + min(9, overlap * 2) + (3 if len(args) >= 2 else 0))

    # Civility (0-20)
    insults = len(_INCIVILITY_MARKERS.findall(combined))
    civility = max(0, 20 - insults * 10)

    total = min(100, clarity + evidence + rebuttal + civility)

    tips: list[str] = []
    if evidence < 18:
        tips.append("Back claims with explicit causal reasoning or empirical examples ('because', 'data shows').")
    if rebuttal < 16:
        tips.append("Directly address and counter your opponent's strongest premise ('however', 'even if').")
    if clarity < 18:
        tips.append("Organize each round into a clear claim, warrant, and impact sentence.")
    if civility < 20:
        tips.append("Attack arguments rather than the debater to preserve civility points.")
    if not tips:
        tips.append("Strong structure, evidence, and rebuttal discipline — ready to challenge the next tier.")

    return total, {
        "clarity": clarity,
        "evidence": evidence,
        "rebuttal": rebuttal,
        "civility": civility,
    }, " ".join(tips)


class HeuristicDebateJudge:
    """Deterministic zero-dependency debate judge for dev and automated tests."""

    provider_name = "heuristic_judge"

    async def judge(
        self,
        *,
        motion: str,
        pro_arguments: list[dict[str, Any]],
        con_arguments: list[dict[str, Any]],
    ) -> JudgeVerdict:
        pro_score, pro_rubric, fb_pro = _score_side_heuristic(pro_arguments, con_arguments)
        con_score, con_rubric, fb_con = _score_side_heuristic(con_arguments, pro_arguments)

        if abs(pro_score - con_score) <= 2:
            winner: DebateWinner = "draw"
            reasoning = (
                f"Close round on '{motion}' (PRO {pro_score} vs CON {con_score}); "
                "declared a draw within the 2-point margin."
            )
        elif pro_score > con_score:
            winner = "pro"
            reasoning = (
                f"PRO prevailed on '{motion}' ({pro_score} vs {con_score}) through stronger "
                "evidence, structure, and direct rebuttal."
            )
        else:
            winner = "con"
            reasoning = (
                f"CON prevailed on '{motion}' ({con_score} vs {pro_score}) through stronger "
                "evidence, structure, and direct rebuttal."
            )

        return JudgeVerdict(
            winner_side=winner,
            pro_score=pro_score,
            con_score=con_score,
            rubric={"pro": pro_rubric, "con": con_rubric},
            feedback_pro=fb_pro,
            feedback_con=fb_con,
            reasoning=reasoning,
            provider=self.provider_name,
            raw_summary={
                "pro_rounds": len(pro_arguments),
                "con_rounds": len(con_arguments),
            },
        )


class OpenAICompatibleDebateJudge:
    """Pluggable LLM judge calling any OpenAI-compatible /chat/completions endpoint."""

    provider_name = "openai_compat_judge"

    def __init__(
        self,
        *,
        api_url: str,
        api_key: str = "",
        model: str = "gpt-4o-mini",
        timeout_seconds: float = 15.0,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self.api_url = api_url
        self.api_key = api_key
        self.model = model
        self.timeout_seconds = timeout_seconds
        self._transport = transport

    async def judge(
        self,
        *,
        motion: str,
        pro_arguments: list[dict[str, Any]],
        con_arguments: list[dict[str, Any]],
    ) -> JudgeVerdict:
        if not self.api_url:
            raise RuntimeError("DEBATE_JUDGE_API_URL is required for openai_compat debate judge")

        headers = {"Content-Type": "application/json"}
        if self.api_key:
            headers["Authorization"] = f"Bearer {self.api_key}"

        transcript = {
            "motion": motion,
            "pro_arguments": [
                {"round": a.get("round_number"), "body": a.get("body")}
                for a in pro_arguments
            ],
            "con_arguments": [
                {"round": a.get("round_number"), "body": a.get("body")}
                for a in con_arguments
            ],
        }
        payload = {
            "model": self.model,
            "temperature": 0.1,
            "response_format": {"type": "json_object"},
            "messages": [
                {
                    "role": "system",
                    "content": (
                        "You are an impartial competitive debate adjudicator. Evaluate PRO and CON "
                        "strictly on clarity (0-25), evidence (0-30), rebuttal (0-25), and civility (0-20). "
                        "Return JSON with keys: winner_side ('pro'|'con'|'draw'), pro_score (0-100), "
                        "con_score (0-100), rubric ({pro:{...}, con:{...}}), feedback_pro, feedback_con, reasoning."
                    ),
                },
                {"role": "user", "content": json.dumps(transcript)},
            ],
        }

        async with httpx.AsyncClient(
            timeout=self.timeout_seconds, transport=self._transport
        ) as client:
            resp = await client.post(self.api_url, json=payload, headers=headers)
            resp.raise_for_status()
            body = resp.json()

        content = body["choices"][0]["message"]["content"]
        parsed = json.loads(content) if isinstance(content, str) else content
        winner = str(parsed.get("winner_side", "draw")).lower()
        if winner not in ("pro", "con", "draw"):
            winner = "draw"
        pro_score = max(0, min(100, int(parsed.get("pro_score", 50))))
        con_score = max(0, min(100, int(parsed.get("con_score", 50))))
        rubric = parsed.get("rubric") or {}

        return JudgeVerdict(
            winner_side=winner,  # type: ignore[arg-type]
            pro_score=pro_score,
            con_score=con_score,
            rubric=rubric,
            feedback_pro=str(parsed.get("feedback_pro", "")),
            feedback_con=str(parsed.get("feedback_con", "")),
            reasoning=str(parsed.get("reasoning", "")),
            provider=self.provider_name,
            raw_summary={"model": self.model},
        )


def build_debate_judge(settings: Settings) -> DebateJudge:
    if settings.debate_judge_provider == "openai_compat":
        return OpenAICompatibleDebateJudge(
            api_url=settings.debate_judge_api_url,
            api_key=settings.debate_judge_api_key,
            model=settings.debate_judge_model,
            timeout_seconds=settings.debate_judge_timeout_seconds,
        )
    return HeuristicDebateJudge()


async def ensure_debate_profile(conn: asyncpg.Connection, user_id: UUID) -> asyncpg.Record:
    """Create a default Level-1 (0 pts) debate profile if missing and return it."""
    return await conn.fetchrow(
        """
        INSERT INTO debate_profiles (user_id)
        VALUES ($1)
        ON CONFLICT (user_id) DO UPDATE SET user_id = EXCLUDED.user_id
        RETURNING user_id, points, level, wins, losses, draws,
                  win_streak, best_streak, challenge_up_active, last_opponent_points
        """,
        user_id,
    )


async def settle_debate_match_tx(
    conn: asyncpg.Connection,
    *,
    match_row: asyncpg.Record,
    winner_side: DebateWinner,
    resolution_type: Literal["concession", "ai_judge", "draw"],
    pro_score: int | None,
    con_score: int | None,
    judge_provider: str | None,
    judge_feedback: dict[str, Any],
) -> dict[str, Any]:
    """Atomically settle a debate match and update both debaters' points, levels, and challenge-up state.

    Must be called inside an open DB transaction with `match_row` locked FOR UPDATE.
    """
    pro_uid = match_row["pro_user_id"]
    con_uid = match_row["con_user_id"]

    # Lock both profiles in deterministic UUID order to prevent deadlocks
    first_uid, second_uid = (pro_uid, con_uid) if str(pro_uid) < str(con_uid) else (con_uid, pro_uid)
    await ensure_debate_profile(conn, first_uid)
    await ensure_debate_profile(conn, second_uid)

    rows = await conn.fetch(
        """
        SELECT user_id, points, level, wins, losses, draws, win_streak, best_streak
        FROM debate_profiles
        WHERE user_id IN ($1, $2)
        ORDER BY user_id ASC
        FOR UPDATE
        """,
        first_uid,
        second_uid,
    )
    prof_by_id = {r["user_id"]: r for r in rows}
    pro_prof = prof_by_id[pro_uid]
    con_prof = prof_by_id[con_uid]

    if winner_side == "draw":
        pro_delta, con_delta = compute_match_points_delta(
            winner_points=pro_prof["points"],
            loser_points=con_prof["points"],
            winner_new_streak=0,
            is_draw=True,
        )
        pro_new_pts = max(0, pro_prof["points"] + pro_delta)
        con_new_pts = max(0, con_prof["points"] + con_delta)
        pro_new_lvl = level_for_points(pro_new_pts)
        con_new_lvl = level_for_points(con_new_pts)

        await conn.execute(
            """
            UPDATE debate_profiles
            SET points = $2, level = $3, draws = draws + 1, win_streak = 0,
                challenge_up_active = FALSE, last_opponent_points = $4, updated_at = NOW()
            WHERE user_id = $1
            """,
            pro_uid,
            pro_new_pts,
            pro_new_lvl,
            con_prof["points"],
        )
        await conn.execute(
            """
            UPDATE debate_profiles
            SET points = $2, level = $3, draws = draws + 1, win_streak = 0,
                challenge_up_active = FALSE, last_opponent_points = $4, updated_at = NOW()
            WHERE user_id = $1
            """,
            con_uid,
            con_new_pts,
            con_new_lvl,
            pro_prof["points"],
        )
        winner_user_id = None
    else:
        win_prof = pro_prof if winner_side == "pro" else con_prof
        lose_prof = con_prof if winner_side == "pro" else pro_prof
        new_streak = win_prof["win_streak"] + 1
        win_delta, lose_delta = compute_match_points_delta(
            winner_points=win_prof["points"],
            loser_points=lose_prof["points"],
            winner_new_streak=new_streak,
            is_draw=False,
        )

        win_new_pts = max(0, win_prof["points"] + win_delta)
        lose_new_pts = max(0, lose_prof["points"] + lose_delta)
        win_new_lvl = level_for_points(win_new_pts)
        lose_new_lvl = level_for_points(lose_new_pts)

        # Winner unlocks challenge_up_active=TRUE so their next debate challenges a higher-points/next-level opponent!
        await conn.execute(
            """
            UPDATE debate_profiles
            SET points = $2, level = $3, wins = wins + 1,
                win_streak = $4, best_streak = GREATEST(best_streak, $4),
                challenge_up_active = TRUE, last_opponent_points = $5, updated_at = NOW()
            WHERE user_id = $1
            """,
            win_prof["user_id"],
            win_new_pts,
            win_new_lvl,
            new_streak,
            lose_prof["points"],
        )
        await conn.execute(
            """
            UPDATE debate_profiles
            SET points = $2, level = $3, losses = losses + 1,
                win_streak = 0, challenge_up_active = FALSE,
                last_opponent_points = $4, updated_at = NOW()
            WHERE user_id = $1
            """,
            lose_prof["user_id"],
            lose_new_pts,
            lose_new_lvl,
            win_prof["points"],
        )

        if winner_side == "pro":
            pro_delta, con_delta = win_delta, lose_delta
            pro_new_pts, con_new_pts = win_new_pts, lose_new_pts
            pro_new_lvl, con_new_lvl = win_new_lvl, lose_new_lvl
            winner_user_id = pro_uid
        else:
            pro_delta, con_delta = lose_delta, win_delta
            pro_new_pts, con_new_pts = lose_new_pts, win_new_pts
            pro_new_lvl, con_new_lvl = lose_new_lvl, win_new_lvl
            winner_user_id = con_uid

    await conn.execute(
        """
        UPDATE debate_matches
        SET status = 'completed',
            winner_side = $2,
            winner_user_id = $3,
            resolution_type = $4,
            pro_score = $5,
            con_score = $6,
            pro_points_delta = $7,
            con_points_delta = $8,
            judge_provider = $9,
            judge_feedback = $10::jsonb,
            completed_at = NOW()
        WHERE id = $1
        """,
        match_row["id"],
        winner_side,
        winner_user_id,
        resolution_type,
        pro_score,
        con_score,
        pro_delta,
        con_delta,
        judge_provider,
        json.dumps(judge_feedback),
    )

    return {
        "match_id": str(match_row["id"]),
        "status": "completed",
        "winner_side": winner_side,
        "winner_user_id": str(winner_user_id) if winner_user_id else None,
        "resolution_type": resolution_type,
        "pro_score": pro_score,
        "con_score": con_score,
        "pro_points_delta": pro_delta,
        "con_points_delta": con_delta,
        "pro_points": pro_new_pts,
        "con_points": con_new_pts,
        "pro_level": pro_new_lvl,
        "pro_level_name": level_name(pro_new_lvl),
        "con_level": con_new_lvl,
        "con_level_name": level_name(con_new_lvl),
        "challenge_next_level_unlocked": winner_side in ("pro", "con"),
        "judge_provider": judge_provider,
        "judge_feedback": judge_feedback,
    }
