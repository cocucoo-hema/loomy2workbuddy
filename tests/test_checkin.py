"""Daily check-in behaviour: friendly errors, throttled retries, persistence."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from loomy2api import checkin
from loomy2api.pool import AccountPool
from tests.support import make_config


def _summary(status="available", amount=2000, day="2026-12-29"):
    return {
        "balance": 10000,
        "daily_balance": 0,
        "available": 10000,
        "daily_checkin": {"status": status, "amount": amount,
                          "businessDate": day, "resetsAt": day + "T16:00:00.000Z"},
    }


class TestCheckin(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)
        self.cfg = make_config(self.dir, "http://127.0.0.1:1/api/v1",
                               checkin_retry_seconds=1800)
        (self.dir / "accounts.json").write_text(json.dumps({"accounts": [
            {"name": "fresh", "session": "s1", "expireAt": 9999999999},
        ]}), encoding="utf-8")
        self.pool = AccountPool(self.cfg)
        self.acc = self.pool.get("fresh")

    def tearDown(self):
        self.tmp.cleanup()

    def test_friendly_claim_error_mapping(self):
        self.assertEqual(
            checkin.friendly_claim_error("points/daily-check-in 失败（HTTP 403）：FREE_REWARD_REJECTED"),
            "当前账号暂不满足领取条件")
        self.assertIn("安全验证", checkin.friendly_claim_error("FREE_REWARD_VERIFICATION_REQUIRED"))
        self.assertEqual(checkin.friendly_claim_error("other failure"), "other failure")

    def test_rejected_claim_is_remembered_and_throttled(self):
        calls = {"claim": 0}

        def fake_claim(session, cfg, day=None):
            calls["claim"] += 1
            raise checkin.CheckinError(
                "points/daily-check-in 失败（HTTP 403）：FREE_REWARD_REJECTED")

        with mock.patch.object(checkin, "points_summary", return_value=_summary()), \
                mock.patch.object(checkin, "daily_checkin", side_effect=fake_claim):
            first = checkin.checkin_account(self.pool, self.acc)
            self.assertTrue(first["ok"])
            self.assertEqual(first["claim_error_friendly"], "当前账号暂不满足领取条件")
            self.assertEqual(self.acc.daily_checkin_error, "当前账号暂不满足领取条件")
            self.assertEqual(self.acc.daily_checkin_status, "available")
            self.assertEqual(self.acc.daily_checkin_amount, 2000)
            self.assertEqual(calls["claim"], 1)

            # automatic pass inside the retry window must not hit the claim endpoint
            second = checkin.checkin_account(self.pool, self.acc)
            self.assertEqual(calls["claim"], 1)
            self.assertEqual(second["claim_error_friendly"], "当前账号暂不满足领取条件")

            # manual force retries once
            checkin.checkin_account(self.pool, self.acc, force=True)
            self.assertEqual(calls["claim"], 2)

        # error and amount survive a save/load round-trip
        self.pool.save(force=True)
        raw = json.loads((self.dir / "accounts.json").read_text(encoding="utf-8"))
        row = raw["accounts"][0]
        self.assertEqual(row["dailyCheckInError"], "当前账号暂不满足领取条件")
        self.assertEqual(row["dailyCheckInAmount"], 2000)
        self.assertGreater(row["dailyCheckInTriedAt"], 0)
        # reloading from disk keeps the retry throttle armed
        reopened = AccountPool(self.cfg).get("fresh")
        self.assertEqual(reopened.daily_checkin_error, "当前账号暂不满足领取条件")
        self.assertGreater(reopened.daily_checkin_tried_at, 0)

    def test_successful_claim_clears_error_and_updates_balance(self):
        self.acc.daily_checkin_error = "旧的错误"
        states = iter([_summary(), _summary(status="claimed", amount=2000),
                       _summary(status="claimed", amount=2000)])

        def fake_claim(session, cfg, day=None):
            return {"status": "claimed", "amount": 2000,
                    "business_date": day or "2026-12-29", "claimed": True}

        with mock.patch.object(checkin, "points_summary", side_effect=lambda *a: next(states)), \
                mock.patch.object(checkin, "daily_checkin", side_effect=fake_claim):
            res = checkin.checkin_account(self.pool, self.acc)
        self.assertTrue(res["claimed"])
        self.assertEqual(self.acc.daily_checkin_error, "")
        self.assertEqual(self.acc.daily_checkin_status, "claimed")
        self.assertEqual(self.acc.daily_checkin_amount, 2000)

    def test_already_claimed_clears_stale_error(self):
        self.acc.daily_checkin_error = "旧的错误"
        with mock.patch.object(checkin, "points_summary",
                               return_value=_summary(status="claimed")):
            res = checkin.checkin_account(self.pool, self.acc)
        self.assertTrue(res["ok"])
        self.assertEqual(self.acc.daily_checkin_error, "")
        self.assertEqual(self.acc.daily_checkin_status, "claimed")


if __name__ == "__main__":
    unittest.main()
