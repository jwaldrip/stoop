from pathlib import Path


def test_reads_fixture():
    assert Path('input.txt').read_text(encoding='utf-8') == 'sample input\n'
