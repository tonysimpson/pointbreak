"""Prints the strings that Python makes with PyUnicode_FromString."""
import sys

import pointbreak

def print_string_arg1(db):
    print(repr(db.read_string(db.registers.rdi)))
    return True

db = pointbreak.create_debugger(sys.executable + ' -c "import itertools"')
db.add_breakpoint('PyUnicode_FromString$', print_string_arg1)
db.continue_to_last_event()

