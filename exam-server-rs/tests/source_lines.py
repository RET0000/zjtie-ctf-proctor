"""Count physical source lines in this repository or a working-tree snapshot."""
import re
import sys
from pathlib import Path


def count(root):
    production = total = 0
    for folder in ('exam-client-rs/src', 'exam-server-rs/src', 'exam-server-rs/public', 'exam-server-rs/tests'):
        base = root / folder
        if not base.is_dir():
            raise FileNotFoundError(base)
        for path in base.rglob('*'):
            if path.suffix not in {'.js', '.cjs', '.py', '.rs', '.html', '.css'}:
                continue
            text = path.read_text(encoding='utf-8')
            total += len(text.splitlines())
            if folder.endswith('/tests'):
                continue
            if path.suffix == '.rs':
                # Top-level test functions and modules in these two snapshots.
                # Assumes their closing brace starts in column one.
                text = re.sub(r'(?ms)^#\[cfg\(test\)\]\n.*?^}\n?', '', text)
            production += len(text.splitlines())
    print(f'{root}: production {production:,}, including tests {total:,}')


if __name__ == '__main__':
    for directory in sys.argv[1:] or ['.']:
        count(Path(directory))
