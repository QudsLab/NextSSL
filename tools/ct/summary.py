#!/usr/bin/env python3
"""Summary of a ct_check run under Valgrind: memcheck findings per operation.

    python3 tools/ct/summary.py LOG PRODUCT     exit 1 when an operation outside tools/ct/expected.txt has findings

Memcheck prints its reports while an operation runs; ct_check prints `ct_check: <op> <alg> rc=N` after the
operation, so each report belongs to the next such line. Standard library only.
"""
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))


def main():
    log, product = sys.argv[1], sys.argv[2]
    expected = set()
    with open(os.path.join(HERE, 'expected.txt'), encoding='utf-8') as f:
        for line in f:
            line = line.split('#', 1)[0].strip()
            if line:
                expected.add(tuple(line.split()[:2]))
    pending, per_op, order = 0, {}, []
    with open(log, encoding='utf-8', errors='replace') as f:
        for line in f:
            if re.match(r'==\d+== (Conditional jump|Use of uninitialised|Syscall param)', line):
                pending += 1
            m = re.match(r'ct_check: (\S+)\s+(\S+)\s+rc=', line)
            if m:
                key = (m.group(1), m.group(2))
                per_op[key] = per_op.get(key, 0) + pending
                order.append(key)
                pending = 0
    bad = 0
    for key in order:
        n = per_op[key]
        tag = 'clean' if n == 0 else ('expected' if key in expected else 'FINDING')
        print('ct %s: %-6s %-28s %4d report(s)  %s' % (product, key[0], key[1], n, tag))
        if n and key not in expected:
            bad += 1
    if pending:
        print('ct %s: %d report(s) after the last operation' % (product, pending))
        bad += 1
    sys.exit(1 if bad else 0)


if __name__ == '__main__':
    main()
