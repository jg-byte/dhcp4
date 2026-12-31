# SPDX-License-Identifier: GPL-3.0-only
"""Check each external author's acceptance of the current agreement."""

import json
import os
import subprocess
import sys

AGREEMENT = "docs/CLA.md"
STATEMENT = "I accept the dhcp4 Contributor License Agreement v1.0."

AUTHORS = """
query($owner: String!, $repo: String!, $pr: Int!, $endCursor: String) {
  repository(owner: $owner, name: $repo) {
    owner { id }
    pullRequest(number: $pr) {
      headRefOid
      author { __typename login ... on Node { id } }
      commits(first: 50, after: $endCursor) {
        pageInfo { hasNextPage endCursor }
        nodes {
          commit {
            authors(first: 100) {
              totalCount
              nodes { user { id login } }
            }
          }
        }
      }
    }
  }
}
"""

COMMENTS = """
query($owner: String!, $repo: String!, $pr: Int!, $endCursor: String) {
  repository(owner: $owner, name: $repo) {
    pullRequest(number: $pr) {
      headRefOid
      comments(first: 100, after: $endCursor) {
        pageInfo { hasNextPage endCursor }
        nodes { author { ... on User { id } } body lastEditedAt }
      }
    }
  }
}
"""


def github(*args):
    return json.loads(subprocess.check_output(["gh", *args]))


def pages(query, repository, number, head=None):
    owner, repo = repository.split("/")
    results = github(
        "api",
        "graphql",
        "--paginate",
        "--slurp",
        f"--raw-field=query={query}",
        f"--raw-field=owner={owner}",
        f"--raw-field=repo={repo}",
        f"--field=pr={number}",
    )
    if not results:
        raise RuntimeError("GitHub returned no pages.")
    for page in results:
        project = page["data"]["repository"]
        if head is not None and project["pullRequest"]["headRefOid"] != head:
            raise RuntimeError("PR changed during the check. Check the latest revision.")
        yield project


def required_authors(projects):
    authors = {}
    exempt = set()
    for project in projects:
        pr = project["pullRequest"]
        author = pr["author"]
        if not author:
            raise ValueError("GitHub could not identify the pull request author.")
        exempt.add(project["owner"]["id"])
        if author["__typename"] == "Bot" and author["login"] == "dependabot":
            exempt.add(author["id"])
        authors[author["id"]] = author["login"]
        if not pr["commits"]["nodes"]:
            raise ValueError("No commits found on the pull request.")
        for node in pr["commits"]["nodes"]:
            # GitHub includes the primary author and Co-authored-by trailers.
            entries = node["commit"]["authors"]
            if not entries["nodes"] or len(entries["nodes"]) != entries["totalCount"]:
                raise ValueError("GitHub did not return all commit authors.")
            for entry in entries["nodes"]:
                user = entry["user"]
                if not user:
                    raise ValueError("Link each commit author's email to a GitHub account.")
                authors[user["id"]] = user["login"]
    if not authors:
        raise ValueError("GitHub returned no authors.")
    return {account: login for account, login in authors.items() if account not in exempt}


def acceptances(projects):
    for project in projects:
        for comment in project["pullRequest"]["comments"]["nodes"]:
            # An editor can change someone else's comment. Require a fresh comment.
            if comment["lastEditedAt"] is not None or comment["body"].strip() != STATEMENT:
                continue
            if author := comment["author"]:
                yield author["id"]


def missing_authors(repository, number, head):
    authors = required_authors(pages(AUTHORS, repository, number, head))
    if not authors:
        return set()

    accepted = set(acceptances(pages(COMMENTS, repository, number, head)))
    checked = {number}
    for account, login in authors.items():
        if account in accepted:
            continue
        # Search can match a different person's comment on the same PR.
        # Only an original comment from the account's stable ID counts.
        candidates = github(
            "search",
            "prs",
            f'"{STATEMENT}"',
            f"--repo={repository}",
            f"--commenter={login}",
            "--match=comments",
            "--sort=created",
            "--order=asc",
            "--limit=1000",
            "--json=number",
        )
        for candidate in candidates:
            previous = candidate["number"]
            if previous in checked:
                continue
            checked.add(previous)
            accepted.update(acceptances(pages(COMMENTS, repository, previous)))
            if account in accepted:
                break
    return authors.keys() - accepted


def check(repository, number):
    # Events can arrive out of order. Always evaluate the current head and comments.
    pr = github("pr", "view", str(number), "--repo", repository, "--json", "state,headRefOid")
    if pr["state"] != "OPEN":
        return

    head = pr["headRefOid"]

    def report(state, description):
        subprocess.run(
            [
                "gh",
                "api",
                "--silent",
                f"repos/{repository}/statuses/{head}",
                "-f",
                "context=Contributor agreement",
                "-f",
                f"state={state}",
                "-f",
                f"description={description}",
                "-f",
                f"target_url=https://github.com/{repository}/blob/main/{AGREEMENT}#acceptance",
            ],
            check=True,
        )

    report("pending", "Checking contributor acceptance")
    try:
        missing = missing_authors(repository, number, head)
    except ValueError as error:
        report("failure", str(error))
        return

    if missing:
        report("failure", f'First contribution? Post "{STATEMENT}" as a new PR comment.')
    else:
        report("success", "No outstanding contributor agreements")


if __name__ == "__main__":
    check(os.environ["GITHUB_REPOSITORY"], int(sys.argv[1]))
