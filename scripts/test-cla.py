# SPDX-License-Identifier: GPL-3.0-only
"""Test the contributor agreement check without network access."""

import json
import unittest
from pathlib import Path
from unittest.mock import patch

import cla


def authors(*ids, opener="alice", bot=False):
    nodes = [{"user": {"id": user, "login": user} if user else None} for user in ids]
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


def conversation(*comments):
    return {"pullRequest": {"comments": {"nodes": comments}}}


class AcceptanceTests(unittest.TestCase):
    def test_statement_matches_agreement_and_template(self):
        root = Path(__file__).resolve().parents[1]
        self.assertIn(f"> {cla.STATEMENT}", (root / cla.AGREEMENT).read_text().splitlines())
        for file in ["PULL_REQUEST_TEMPLATE.md", "CONTRIBUTING.md"]:
            self.assertIn(cla.STATEMENT, (root / ".github" / file).read_text())

    def test_each_external_author_including_coauthors(self):
        pages = [authors("owner", "bob"), authors("bob", "carol")]
        self.assertEqual(cla.required_authors(pages).keys(), {"alice", "bob", "carol"})

    def test_exemptions_apply_only_to_the_specific_account(self):
        self.assertFalse(cla.required_authors([authors("owner", opener="owner")]))
        automated = authors("dependabot", "alice", opener="dependabot", bot=True)
        self.assertEqual(cla.required_authors([automated]).keys(), {"alice"})
        human = authors("dependabot", opener="dependabot")
        self.assertEqual(cla.required_authors([human]).keys(), {"dependabot"})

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
        self.assertEqual(list(cla.acceptances([conversation(*comments)])), ["alice"])

    @patch("cla.github")
    @patch("cla.pages")
    def test_returning_authors_share_a_previous_pull_request(self, pages, search):
        contributors = authors("bob", "carol")
        contributors["pullRequest"]["author"]["login"] = "renamed"
        pages.side_effect = [
            [contributors],
            [conversation(comment("bob"))],
            [conversation(), conversation(comment("alice"), comment("carol"))],
        ]
        search.return_value = [{"number": 42}, {"number": 8}]
        self.assertEqual(cla.missing_authors("org/project", 42, "abc"), set())
        search.assert_called_once()
        self.assertIn("--repo=org/project", search.call_args.args)
        self.assertIn("--commenter=renamed", search.call_args.args)
        pages.assert_called_with(cla.COMMENTS, "org/project", 8)

    @patch("cla.github", return_value=[{"number": 8}])
    @patch("cla.pages")
    def test_search_hit_alone_cannot_prove_acceptance(self, pages, search):
        pages.side_effect = [
            [authors("alice")],
            [conversation()],
            [conversation(comment("bob"), comment("alice", edited="2026-01-01T00:00:00Z"))],
        ]
        self.assertEqual(cla.missing_authors("org/project", 42, "abc"), {"alice"})

    @patch("cla.subprocess.check_output")
    def test_new_head_cannot_use_a_stale_result(self, output):
        output.return_value = json.dumps(
            [{"data": {"repository": {"pullRequest": {"headRefOid": "new"}}}}]
        )
        with self.assertRaises(RuntimeError):
            list(cla.pages(cla.AUTHORS, "org/project", 42, "old"))

    @patch("cla.subprocess.run")
    @patch("cla.github")
    @patch("cla.pages")
    def test_comment_addition_and_deletion_refresh_status(self, pages, github, report):
        for comments, expected in [
            ([comment("bob")], "failure"),
            ([comment("alice"), comment("bob")], "success"),
            ([comment("alice")], "failure"),
        ]:
            pages.side_effect = [[authors("alice", "bob")], [conversation(*comments)]]
            github.side_effect = [{"state": "OPEN", "headRefOid": "abc"}, []]
            github.reset_mock()
            cla.check("org/project", 42)
            self.assertEqual(github.call_count, 1 if expected == "success" else 2)
            self.assertIn("state=pending", report.call_args_list[-2].args[0])
            self.assertIn("repos/org/project/statuses/abc", report.call_args.args[0])
            self.assertIn("state=" + expected, report.call_args.args[0])


if __name__ == "__main__":
    unittest.main()
