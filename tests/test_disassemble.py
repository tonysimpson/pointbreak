import sys

import pointbreak
import pytest


@pytest.fixture
def db():
    """A debugger stopped at the start of Python's main function."""
    db = pointbreak.create_debugger(sys.executable + ' -c pass')
    db.add_breakpoint('main')
    db.next_event()
    yield db
    db.sigkill()


def test_disassemble(db):
    rip = db.registers.rip
    instructions = db.disassemble(rip, 32)
    assert instructions[0].address == rip
    assert instructions[1].address == rip + instructions[0].size


def test_jump_target(db):
    jump = db.disassemble(db.registers.rip, 16)[0]
    assert jump.mnemonic == 'jmp'
    assert jump.target is not None


def test_breakpoints_are_hidden(db):
    jump = db.disassemble(db.registers.rip, 16)[0]
    db.add_breakpoint(jump.target, immediately=True)
    assert db.read(jump.target, 1) == b'\xcc'
    assert db.disassemble(jump.target, 16)[0].mnemonic != 'int3'


def test_list(db, capsys):
    db.list(3)
    lines = capsys.readouterr().out.splitlines()
    assert len(lines) == 3
    assert lines[0].startswith('=> ')
    assert 'main+0x0' in lines[0]
