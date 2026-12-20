import sys

import pointbreak
import pytest


@pytest.fixture
def db():
    """A debugger stopped at the start of Py_BytesMain, which every Python exports."""
    db = pointbreak.create_debugger(sys.executable + ' -c pass')
    db.add_breakpoint('Py_BytesMain')
    db.next_event()
    yield db
    db.sigkill()


def test_set_frame_register(db):
    registers = db.frame.registers
    registers.rbx = 1234
    assert registers.rbx == 1234


def test_stack_slices(db):
    words = [db.stack[i] for i in range(4)]
    assert db.stack[:3] == words[:3]
    assert db.stack[1:4] == words[1:4]
    assert db.stack[0:4:2] == words[0:4:2]
