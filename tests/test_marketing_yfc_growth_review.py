from __future__ import annotations

import json
import subprocess
import sys
import unittest

from marketing.seo_research import SeoResearchDenied
from marketing.yfc_growth_review import INPUT_SCHEMA, ORIGIN, build_growth_review

PROGRAM = "/programs/full-body-3-days"
CALCULATOR = "/calculators/1rm"


def page(path=PROGRAM, **changes):
    return {"path": path, "intent": "informational", "status": 200,
            "canonical": ORIGIN + path, "in_sitemap": True, "indexable": True,
            "reachable_from_home": True, **changes}


def request(**changes):
    return {"schema": INPUT_SCHEMA, "as_of": "2026-12-13",
            "inventory": {"observed_at": "2026-12-13", "pages": [page(), page(CALCULATOR)]},
            **changes}


def gsc(*, path=PROGRAM, impressions=200, clicks=1, position=5,
        start="2026-11-15", end="2026-12-12", observed="2026-12-13"):
    return {"property": "sc-domain:your-fitness-coach.ru", "transport": "owner_export",
            "period_start": start, "period_end": end, "observed_at": observed,
            "data_latest_date": end, "search_type": "web", "dimensions": ["page"],
            "ctr_unit": "fraction", "rows": [{"page": ORIGIN + path, "impressions": impressions,
                                             "clicks": clicks, "ctr": clicks / impressions,
                                             "position": position}]}


def search(*, source="google_search_console", raw_query="public-test-phrase", **changes):
    return {"source": source, "source_type": "owner_export", "observed_at": "2026-12-13",
            "period_start": "2026-11-15", "period_end": "2026-12-12", "query": raw_query,
            "search_intent": "transactional", "page": ORIGIN + PROGRAM, "impressions": 125,
            "limitations": "Synthetic test data for the source contract", "owner_attested": True,
            "evidence_sha256": "1" * 64, **changes}


def funnel(start, end, *, eligible=60, completed=9):
    return {"source": "yfc_aggregate", "page": PROGRAM, "outcome_event": "public_program_saved",
            "period_start": start, "period_end": end, "observed_at": "2026-12-13",
            "eligible": eligible, "completed": completed}


def get_kinds(result):
    return [row["kind"] for row in result["opportunities"]]


class GrowthReviewTests(unittest.TestCase):
    def test_sparse_search_retains_pilot_boundary_without_ctr_or_scale_claim(self):
        result = build_growth_review(request(gsc_page_snapshot=gsc(
            path=CALCULATOR, impressions=11, clicks=1, position=38)))
        self.assertEqual(result["wave_2"]["existing_1rm"], "PILOT_GO")
        self.assertEqual(result["wave_2"]["expansion"], "DEFER")
        self.assertEqual(result["opportunities"], [])
        self.assertEqual(result["sources"]["organic_funnel"], "NO_DATA")
        self.assertEqual(result["measurement"]["decision"], "NOT_PUBLISHED")

    def test_independent_technical_and_search_review_triggers(self):
        inventory = {"observed_at": "2026-12-13", "pages": [
            page(status=308), page(CALCULATOR, reachable_from_home=False,
                                   coverage={"source": "google_search_console",
                                             "observed_at": "2026-12-12", "status": "excluded"}),
        ]}
        result = build_growth_review(request(inventory=inventory, gsc_page_snapshot=gsc(),
                                             observations=[search()]))
        self.assertEqual(get_kinds(result), [
            "CANONICAL_OR_INDEXABILITY", "INDEX_COVERAGE_REVIEW", "INTERNAL_LINK",
            "CTR_REVIEW", "INTENT_REVIEW",
        ])
        self.assertTrue(all(item["requires_yfc_owner_ready"] for item in result["opportunities"]))

    def test_rejects_bad_gsc_scope_and_never_promotes_yandex_to_page_intent(self):
        bad = gsc()
        bad["property"] = "sc-domain:example.org"
        with self.assertRaisesRegex(SeoResearchDenied, "property_mismatch"):
            build_growth_review(request(gsc_page_snapshot=bad))
        result = build_growth_review(request(gsc_page_snapshot=gsc(position=18),
                                             observations=[search(source="yandex_webmaster")]))
        self.assertEqual(get_kinds(result), ["RANKING_REVIEW"])
        self.assertIsNone(result["query_context"][0]["page"])
        self.assertEqual(result["sources"]["yandex_webmaster"], "OPERATOR_EXPORT")

    def test_private_input_is_rejected_or_retained_only_in_memory(self):
        private_value = "account@example.org"
        result = build_growth_review(request(observations=[search(raw_query=private_value)],
                                             draft_asset=PROGRAM))
        self.assertNotIn(private_value, json.dumps(result))
        for path in ("/app", "/foods/private-item", "/shares/token", "/?email=private"):
            with self.subTest(path=path):
                data = request(inventory={"observed_at": "2026-12-13", "pages": [page(path)]})
                with self.assertRaisesRegex(SeoResearchDenied, "^growth_path_invalid$"):
                    build_growth_review(data)
        with self.assertRaisesRegex(SeoResearchDenied, "^growth_fields_invalid$"):
            build_growth_review(request(publication_allowed=True, yfc_owner_ready=True))
        self.assertFalse(result["publication_allowed"])
        self.assertFalse(result["yfc_write_allowed"])
        self.assertFalse(result["outbound_messages_allowed"])

    def test_creates_distinct_drafts_for_an_observed_released_asset(self):
        result = build_growth_review(request(draft_asset=PROGRAM))
        self.assertEqual(set(result["drafts"]), {"telegram", "vk", "dzen", "short_video", "fitness_community"})
        drafts = list(result["drafts"].values())
        self.assertEqual(len({draft["body"] for draft in drafts}), 5)
        for draft in drafts:
            self.assertEqual(draft["canonical_url"], ORIGIN + PROGRAM)
            self.assertEqual(draft["status"], "DRAFT")
            self.assertTrue(draft["requires_yfc_owner_ready"])
        inventory = {"observed_at": "2026-12-13", "pages": [page(indexable=False)]}
        with self.assertRaisesRegex(SeoResearchDenied, "growth_draft_asset_unverified"):
            build_growth_review(request(draft_asset=PROGRAM, inventory=inventory))

    def test_aggregate_conversion_uses_real_denominator_and_suppresses_small_cells(self):
        small = funnel("2026-11-15", "2026-12-12", eligible=2, completed=0)
        large = {**small, "page": CALCULATOR, "outcome_event": "calculator_result", "eligible": 30}
        result = build_growth_review(request(funnel=[small, large]))
        self.assertEqual(result["funnel"][0]["quality"], "LOW_VOLUME")
        self.assertIsNone(result["funnel"][0]["completed"])
        self.assertEqual(get_kinds(result), ["CONVERSION_REVIEW"])
        self.assertEqual(result["opportunities"][0]["page"], CALCULATOR)

    def test_measurement_compares_full_non_overlapping_windows_and_retains_hold(self):
        before = funnel("2026-10-15", "2026-11-11", completed=5)
        after = funnel("2026-11-13", "2026-12-10", completed=9)
        measurement = {
            "page": PROGRAM, "published_on": "2026-11-12", "observed_issue": "none",
            "before": before, "after": after,
            "search_before": gsc(start="2026-10-15", end="2026-11-11"),
            "search_after": gsc(start="2026-11-13", end="2026-12-10", clicks=3),
        }
        got = build_growth_review(request(measurement=measurement))["measurement"]
        self.assertEqual(got["decision"], "KEEP")
        self.assertEqual(got["search_comparison"]["difference"]["clicks"], 2)
        gone = build_growth_review(request(measurement={**measurement, "observed_issue": "privacy"}))
        self.assertEqual(gone["measurement"]["decision"], "STOP")
        broken = build_growth_review(request(measurement={**measurement, "observed_issue": "broken_flow"}))
        self.assertEqual(broken["measurement"]["decision"], "REFINE")
        too_early = {"page": PROGRAM, "published_on": "2026-12-01", "observed_issue": "none"}
        self.assertEqual(build_growth_review(request(measurement=too_early))["measurement"]["decision"],
                         "WAIT")
        self.assertEqual(build_growth_review(request(measurement={**measurement, "after": None}))
                         ["measurement"]["reason"], "NO_DATA")
        with self.assertRaisesRegex(SeoResearchDenied, "growth_measurement_windows_not_comparable"):
            build_growth_review(request(measurement={**measurement, "after": before}))

    def test_existing_h12_gap_can_recommend_a_review_but_cannot_enable_expansion(self):
        topic = "public-test-phrase"
        packet = {
            "schema": "hermes-h12-seo-offline-input-v1", "theme": "market_research",
            "research_item": None, "observations": [search()],
            "selected_query": topic, "as_of": "2026-12-13",
            "site_gap": {"site": ORIGIN, "clusters": [{"cluster": topic, "phrases": [topic],
                                                     "maybe_covered": False}]},
        }
        result = build_growth_review(request(expansion_evidence=packet))
        self.assertEqual(result["wave_2"]["expansion_evidence"]["status"], "REVIEW")
        self.assertEqual(result["wave_2"]["expansion"], "DEFER")
        self.assertNotIn(topic, json.dumps(result))

    def test_existing_cli_exposes_review_json_and_redacts_duplicate_input(self):
        args = [sys.executable, "-B", "-X", "utf8", "-m", "scripts.hermes_seo_research", "--growth-review"]
        result = subprocess.run(args, input=json.dumps(request(draft_asset=PROGRAM)).encode(),
                                capture_output=True, check=True, timeout=15)
        self.assertFalse(json.loads(result.stdout)["publication_allowed"])
        denied = subprocess.run(args, input=b'{"schema":"lookup-secret","schema":"other"}',
                                capture_output=True, check=False, timeout=15)
        self.assertEqual(denied.returncode, 2)
        self.assertEqual(json.loads(denied.stdout), {"status": "REJECTED", "reason": "duplicate_input_key"})
