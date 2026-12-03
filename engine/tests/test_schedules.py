"""Schedule enforcement tests."""

from __future__ import annotations

from datetime import datetime
from zoneinfo import ZoneInfo

from app.pipeline import ALLOWED, BLOCKED, Pipeline, Snapshot

CATEGORIES = {
    "adult": True,
    "gambling": True,
    "betting": True,
    "phishing": True,
    "malware": True,
    "suspicious": True,
    "ads": True,
    "social": False,
    "streaming": False,
    "gaming": False,
    "downloads": True,
    "crypto": True,
}

DHAKA = ZoneInfo("Asia/Dhaka")


def at(hour: int, minute: int = 0, day: int = 0) -> datetime:
    # 2026-11-09 is a Monday, so day offsets map to weekday() indices.
    base = datetime(2026, 11, 9, hour, minute, tzinfo=DHAKA)
    from datetime import timedelta

    return base + timedelta(days=day)


def snapshot(**overrides) -> Snapshot:
    payload = {
        "network_id": "net_test",
        "key": "net_test",
        "version": "v1",
        "categories": CATEGORIES,
        "rules": [],
        "safesearch": True,
        "block_doh": False,
        "timezone": "Asia/Dhaka",
        "schedules": [],
    }
    payload.update(overrides)
    return Snapshot.from_api(payload)


pipeline = Pipeline()

BEDTIME = {
    "id": "s1",
    "name": "Bedtime",
    "action": "pause",
    "categories": [],
    "start": "22:00",
    "end": "06:00",
    "days": [0, 1, 2, 3, 4, 5, 6],
}

STUDY = {
    "id": "s2",
    "name": "Study time",
    "action": "block",
    "categories": ["social", "gaming"],
    "start": "16:00",
    "end": "18:00",
    "days": [0, 1, 2, 3, 4],
}


def test_pause_schedule_blocks_during_window():
    snap = snapshot(schedules=[BEDTIME])
    decision = pipeline.evaluate("news.example.org", snap, now=at(23, 30))
    assert decision.action == BLOCKED
    assert decision.layer == "L0_SCHEDULE"
    assert decision.category == "schedule"


def test_pause_schedule_allows_outside_window():
    snap = snapshot(schedules=[BEDTIME])
    decision = pipeline.evaluate("news.example.org", snap, now=at(15, 0))
    assert decision.action == ALLOWED


def test_overnight_window_covers_after_midnight():
    snap = snapshot(schedules=[BEDTIME])
    # 01:30 on Tuesday is inside Monday's 22:00–06:00 window.
    decision = pipeline.evaluate("news.example.org", snap, now=at(1, 30, day=1))
    assert decision.action == BLOCKED


def test_pause_keeps_critical_infrastructure_reachable():
    snap = snapshot(schedules=[BEDTIME])
    decision = pipeline.evaluate("bangladesh.gov.bd", snap, now=at(23, 30))
    assert decision.action == ALLOWED
    assert decision.layer == "L1_TRUSTED"


def test_category_schedule_blocks_only_listed_categories():
    snap = snapshot(schedules=[STUDY])
    blocked = pipeline.evaluate("tiktok.com", snap, now=at(16, 30))
    assert blocked.action == BLOCKED
    assert blocked.layer == "L0_SCHEDULE"

    # Outside the window the disabled social category lets it through.
    allowed = pipeline.evaluate("tiktok.com", snap, now=at(20, 0))
    assert allowed.action == ALLOWED


def test_category_schedule_overrides_disabled_category():
    snap = snapshot(schedules=[STUDY])
    decision = pipeline.evaluate("instagram.com", snap, now=at(17, 15))
    assert decision.action == BLOCKED
    assert decision.category == "social"


def test_schedule_without_categories_behaves_as_pause():
    every_day = {**BEDTIME, "action": "block", "categories": []}
    snap = snapshot(schedules=[every_day])
    assert pipeline.evaluate("example.org", snap, now=at(23, 0)).action == BLOCKED


def test_disabled_schedules_are_not_in_snapshot():
    # The API only sends enabled schedules; an empty list means no enforcement.
    snap = snapshot(schedules=[])
    assert pipeline.evaluate("tiktok.com", snap, now=at(16, 30)).action == ALLOWED


def test_weekday_filter_is_respected():
    weekday_only = {**STUDY, "days": [0]}
    snap = snapshot(schedules=[weekday_only])
    monday = pipeline.evaluate("tiktok.com", snap, now=at(16, 30, day=0))
    tuesday = pipeline.evaluate("tiktok.com", snap, now=at(16, 30, day=1))
    assert monday.action == BLOCKED
    assert tuesday.action == ALLOWED


def test_app_schedule_blocks_specific_app_during_window():
    # Parents set: Block TikTok & FreeFire during Homework hours (17:00 - 19:00)
    homework = {
        "id": "s_hw",
        "name": "Homework Mode",
        "action": "block",
        "categories": [],
        "apps": ["tiktok", "freefire"],
        "start": "17:00",
        "end": "19:00",
        "days": [0, 1, 2, 3, 4],
    }
    snap = snapshot(schedules=[homework])

    # During homework window: TikTok is blocked by schedule
    d_tiktok = pipeline.evaluate("tiktok.com", snap, now=at(17, 30))
    assert d_tiktok.action == BLOCKED
    assert d_tiktok.layer == "L0_SCHEDULE"
    assert "TikTok" in d_tiktok.reason

    # During homework window: FreeFire is blocked by schedule
    d_ff = pipeline.evaluate("freefiremobile.com", snap, now=at(18, 0))
    assert d_ff.action == BLOCKED
    assert d_ff.layer == "L0_SCHEDULE"

    # Other apps/services (like Wikipedia) stay open!
    d_wiki = pipeline.evaluate("wikipedia.org", snap, now=at(17, 30))
    assert d_wiki.action == ALLOWED

    # After homework window: TikTok is allowed again
    d_after = pipeline.evaluate("tiktok.com", snap, now=at(19, 30))
    assert d_after.action == ALLOWED

