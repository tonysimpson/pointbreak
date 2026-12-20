# Pointbreak

Pointbreak lets you write Python programs that debug or analyse other programs. It works like a debugger, but because it's a Python library you can extend it and interact with it easily.

Pointbreak is designed to make debugging and analysing complex things like JITs simpler, without having to add lots of debugging code to the target.

[EuroPython 2018 lightning talk](https://www.youtube.com/watch?v=czHfx2MVch0)

## Install
Pointbreak runs on x86-64 Linux:
```
pip install pointbreak
```
To build it from source, it needs libunwind:
```
sudo apt install libunwind-dev
pip install .
```

## Example: print Boo! when a function is called
`ghost.c` is a silly program that does nothing much on its own:
```C
void there_is_a_ghost(void) {
    return;
}

int main(int argc, char *argv[]) {
    int i;
    for (i = 0; i < 10; i++) {
        there_is_a_ghost();
    }
    return 0;
}
```
Compile it with `gcc ghost.c -o ghost`. Running `./ghost` prints nothing, but `python boo_ghost.py` prints `Boo!` ten times:
```python
import pointbreak

def print_boo(debugger):
    print("Boo!")
    return True  # keep the breakpoint; False removes it

db = pointbreak.create_debugger('./ghost')
db.add_breakpoint('there_is_a_ghost', print_boo)
db.continue_to_last_event()
```
Our Python function is called each time `there_is_a_ghost` is.

## Looking around
Without a function, a breakpoint stops the program for you to look at:
```python
db = pointbreak.create_debugger('./ghost')
db.add_breakpoint('there_is_a_ghost')
db.next_event()

db.registers.rip                             # 0x555555555129
db.address_to_description(db.registers.rip)  # 'there_is_a_ghost'
db.read(db.registers.rsp, 8)                 # 8 bytes from the stack
db.backtrace()                               # [<Frame _start>, ..., <Frame main>, <Frame there_is_a_ghost>]
db.list(3)                                   # the next 3 instructions
```
`db.list` prints:
```
=> 0x555555555129  there_is_a_ghost+0x0     push rbp
   0x55555555512a  there_is_a_ghost+0x1     mov rbp, rsp
   0x55555555512d  there_is_a_ghost+0x4     nop
```
`db.disassemble(address, size)` gives the same instructions as objects, to use in your own code. There are more examples in the examples directory.

## Advantages
* Breakpoints can be any Python callable
* A simple API
* Can be used from a Python REPL like IPython
* Can easily be embedded in other things, e.g. a Flask app
* Easy to add support for custom symbols and JIT-generated code
* Simpler and less restrictive than GDB's Python API

## Disadvantages
* Early development
* Missing many standard debugger features
* Other issues: see https://github.com/tonysimpson/pointbreak/issues
