"""Builds the C extensions, pyproject.toml has everything else."""
from setuptools import Extension, setup

setup(
    ext_modules=[
        Extension("pointbreak.process", ["pointbreak/process.c"]),
        Extension("pointbreak.ptrace", ["pointbreak/ptrace.c"]),
        Extension(
            "pointbreak.ptraceunwind",
            ["pointbreak/ptraceunwind.c"],
            libraries=["unwind-generic", "unwind-ptrace"],
        ),
    ],
)
