"""Prepare and check release notes before the release becomes public."""

import argparse
import json
import re
import subprocess
from pathlib import Path


REPOSITORY = 'jwaldrip/stoop'
VERSION = re.compile(r'v([0-9]+)\.([0-9]+)\.([0-9]+)')


def output(*args):
    return subprocess.check_output(args, text=True, encoding='utf-8')


def previous_release(tag, releases):
    # The v0 alias moves. A Cargo version can also be skipped without ever
    # publishing a release. Only actual stable releases define boundaries.
    def version(name):
        return tuple(map(int, VERSION.fullmatch(name).groups()))

    if not VERSION.fullmatch(tag):
        raise ValueError('expected a version tag vX.Y.Z')
    stable = [name for name in releases if VERSION.fullmatch(name)]
    if not stable:
        raise ValueError('cannot establish the previous published release')
    previous = max(stable, key=version)
    if version(previous) >= version(tag):
        raise ValueError(f'{tag} does not follow the published release {previous}')
    return previous


def merged_pulls(repo):
    # Several PRs can land under the same merge commit. Its subject names
    # only one of them. Keep every GitHub association, across all pages.
    rows = output('gh', 'api', '--paginate', f'repos/{repo}/pulls?state=closed&per_page=100',
                  '--jq', '.[] | select(.merged_at != null) | [.number, .merge_commit_sha] | @tsv')
    pulls = {}
    for row in rows.splitlines():
        number, sha = row.split('\t')
        if not number.isdecimal() or not re.fullmatch('[0-9a-f]{40}', sha):
            raise ValueError('invalid merge record from GitHub')
        pulls[number] = sha
    if not pulls:
        raise ValueError('cannot establish the merged PR inventory')
    return pulls


def check_link(body, repo, previous, tag):
    expected = f'https://github.com/{repo}/compare/{previous}...{tag}'
    if re.findall(r'^\*\*Full Changelog\*\*:\s*(\S+)', body, re.MULTILINE) != [expected]:
        raise ValueError(f'expected exactly one changelog for {previous}...{tag}')


def validate(body, repo, previous, tag, source, pulls):
    check_link(body, repo, previous, tag)
    commits = set(output('git', 'rev-list', f'{previous}..{source}', '--').splitlines())
    wanted = {number for number, sha in pulls.items() if sha in commits}
    links = re.compile(r' in ' + re.escape(f'https://github.com/{repo}/pull/') + r'(\d+)\s*$', re.MULTILINE)
    generated = body.partition("## What's Changed\n")[2]
    changes, _, contributors = generated.partition('\n## New Contributors')
    actual = links.findall(changes)
    missing = wanted - set(actual)
    extra = (set(actual) | set(links.findall(contributors))) - wanted
    if missing or extra or len(actual) != len(set(actual)):
        raise ValueError(f'PR mismatch for {previous}..{source}: missing {sorted(missing)}, '
                         f'extra {sorted(extra)}, duplicates {len(actual) - len(set(actual))}')


def published_base(repo, tag):
    releases = output('gh', 'api', '--paginate', f'repos/{repo}/releases?per_page=100',
                      '--jq', '.[] | select(.draft == false and .prerelease == false) | .tag_name')
    return previous_release(tag, releases.splitlines())


def generate(repo, tag, source):
    # Never let GitHub infer the start tag from the ancestry of a metadata
    # commit. Its last reachable release can be hundreds of PRs behind.
    previous = published_base(repo, tag)
    notes = json.loads(output('gh', 'api', '--method', 'POST', f'repos/{repo}/releases/generate-notes',
                              '-f', f'tag_name={tag}', '-f', f'previous_tag_name={previous}',
                              '-f', f'target_commitish={source}'))
    body = notes['body']
    validate(body, repo, previous, tag, source, merged_pulls(repo))
    return body


def verify_draft(tag, expected):
    # A concurrent publication can change the boundary while assets upload.
    previous = published_base(REPOSITORY, tag)
    draft = json.loads(output('gh', 'release', 'view', tag, '--json', 'tagName,isDraft,body'))
    if (draft['tagName'] != tag or draft['isDraft'] is not True
            or draft['body'].rstrip('\n') != expected.rstrip('\n')):
        raise ValueError(f'{tag} draft differs from the verified release notes')
    check_link(draft['body'], REPOSITORY, previous, tag)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('tag')
    parser.add_argument('file', type=Path)
    parser.add_argument('--verify-draft', action='store_true')
    args = parser.parse_args()
    if args.verify_draft:
        verify_draft(args.tag, args.file.read_text(encoding='utf-8'))
    else:
        source = output('git', 'rev-parse', '--verify', 'HEAD').strip()
        body = generate(REPOSITORY, args.tag, source)
        args.file.write_text(body, encoding='utf-8')


if __name__ == '__main__':
    main()
