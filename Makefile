# make test       build pointbreak and run the tests
# make release    tag the version in pointbreak/version.py, and push the tag
#                 for GitHub to build and upload to PyPI

# don't print each command before running it
.SILENT:

# PYENV_VERSION lets pyenv find python3.15 when it isn't the default
PYTHON ?= PYENV_VERSION=3.15.2 python3.15
PY = .venv/bin/python

.venv/.done: Makefile
	echo "Creating .venv"
	$(PYTHON) -m venv --clear .venv
	$(PY) -m pip install -q --disable-pip-version-check setuptools pytest capstone intervaltree pyelftools
	touch $@

.PHONY: test
test: .venv/.done
	echo "Building, compiler output in build/build.log"
	mkdir -p build
	$(PY) setup.py build_ext --inplace > build/build.log 2>&1 || { cat build/build.log; exit 1; }
	$(PY) -m pytest -q tests

.PHONY: release
release:
	git diff --quiet HEAD || { echo "commit your changes first"; exit 1; }
	git fetch -q origin main
	test "$$(git rev-parse HEAD)" = "$$(git rev-parse origin/main)" || { echo "push main first"; exit 1; }
	version=$$(sed -n 's/^__version__ = "\(.*\)"/\1/p' pointbreak/version.py); \
	git tag -a v$$version -m "pointbreak $$version" && git push origin v$$version
