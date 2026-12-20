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


def test_disassemble(db):
    rip = db.registers.rip
    instructions = db.disassemble(rip, 32)
    assert instructions[0].address == rip
    assert instructions[1].address == rip + instructions[0].size


def test_call_target(db):
    instructions = db.disassemble(db.registers.rip, 100)
    call = next(i for i in instructions if i.mnemonic == 'call')
    assert call.target == int(call.operands, 16)


def test_breakpoints_are_hidden(db):
    second = db.disassemble(db.registers.rip, 32)[1]
    db.add_breakpoint(second.address, immediately=True)
    assert db.read(second.address, 1) == b'\xcc'
    assert db.disassemble(second.address, 16)[0] == second


def test_list(db, capsys):
    db.list(3)
    lines = capsys.readouterr().out.splitlines()
    assert len(lines) == 3
    assert lines[0].startswith('=> ')
    assert 'Py_BytesMain+0x0' in lines[0]
