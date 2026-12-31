# SPDX-License-Identifier: GPL-3.0-only
"""Test the contributor agreement check without network access."""

import json
import unittest
from pathlib import Path
from unittest.mock import patch

import cla


def authors(*ids, opener="alice", bot=False):
    nodes = [{"user": {"id": user} if user else None} for user in ids]
    return {
        "owner": {"id": "owner"},
        "pullRequest": {
            "author": {"id": opener, "login": opener, "__typename": "Bot" if bot else "User"},
            "commits": {
                "nodes": [{"commit": {"authors": {"nodes": nodes, "totalCount": len(ids)}}}]
            },
        },
    }


def comment(user, body=cla.STATEMENT, edited=None):
    return {"author": {"id": user} if user else None, "body": body, "lastEditedAt": edited}


class AcceptanceTests(unittest.TestCase):
    def test_statement_matches_agreement_and_template(self):
        root = Path(__file__).resolve().parents[1]
        self.assertIn(f"> {cla.STATEMENT}", (root / cla.AGREEMENT).read_text().splitlines())
        self.assertIn(cla.STATEMENT, (root / ".github/PULL_REQUEST_TEMPLATE.md").read_text())

    def test_each_external_author_including_coauthors(self):
        pages = [authors("owner", "bob"), authors("bob", "carol")]
        self.assertEqual(cla.required_authors(pages), {"alice", "bob", "carol"})

    def test_exemptions_apply_only_to_the_specific_account(self):
        self.assertFalse(cla.required_authors([authors("owner", opener="owner")]))
        automated = authors("dependabot", "alice", opener="dependabot", bot=True)
        self.assertEqual(cla.required_authors([automated]), {"alice"})
        human = authors("dependabot", opener="dependabot")
        self.assertEqual(cla.required_authors([human]), {"dependabot"})

    def test_incomplete_authorship_blocks_acceptance(self):
        incomplete = authors("alice")
        incomplete["pullRequest"]["commits"]["nodes"][0]["commit"]["authors"]["totalCount"] = 2
        for page in (incomplete, authors(None), authors()):
            with self.assertRaises(ValueError):
                cla.required_authors([page])

    def test_only_exact_unedited_comments_from_identified_accounts_count(self):
        comments = [
            comment("edited", edited="2026-01-01T00:00:00Z"),
            comment("quote", "> " + cla.STATEMENT),
            comment("wrong", cla.STATEMENT.replace("v1.0", "v0.9")),
            comment(None),
            comment("alice", cla.STATEMENT + "\n"),
        ]
        page = {"pullRequest": {"comments": {"nodes": comments}}}
        self.assertEqual(list(cla.acceptances([page])), ["alice"])

    @patch("cla.subprocess.check_output")
    def test_new_head_cannot_use_a_stale_result(self, output):
        output.return_value = json.dumps(
            [{"data": {"repository": {"pullRequest": {"headRefOid": "new"}}}}]
        )
        with self.assertRaises(RuntimeError):
            list(cla.pages(cla.AUTHORS, "org/project", 42, "old"))

    @patch("cla.subprocess.run")
    @patch("cla.subprocess.check_output", return_value='{"state":"OPEN","headRefOid":"abc"}')
    @patch("cla.pages")
    def test_comment_addition_and_deletion_refresh_status(self, pages, view, report):
        for comments, expected in [
            ([comment("bob")], "failure"),
            ([comment("alice"), comment("bob")], "success"),
            ([comment("alice")], "failure"),
        ]:
            pages.side_effect = [
                [authors("alice", "bob")],
                [{"pullRequest": {"comments": {"nodes": comments}}}],
            ]
            cla.check("org/project", 42)
            self.assertIn("state=pending", report.call_args_list[-2].args[0])
            self.assertIn("repos/org/project/statuses/abc", report.call_args.args[0])
            self.assertIn("state=" + expected, report.call_args.args[0])


if __name__ == "__main__":
    unittest.main()
