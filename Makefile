# make test               every test
# make docs               the documentation site into site/ (the website's copy, with the brand kit)
# make docs-box           the same without the brand kit into site-box/ (the copy shipped in the .deb)
# make test T=test_x      one module
# make test T=agent/test_x  one module of the agent (tests/agent/); make test-agent: all of them
# make lint               the linter over all Python code (the rules are in pyproject.toml)
# WEB=1 make test ...     also install the console deps; web tests then FAIL instead of skipping
PY := .venv/bin/python
export SWIRLGATE_REQUIRE_WEB := $(WEB)

.PHONY: test test-agent lint venv dev docs docs-box deb

DOCS_BIN := .venv-docs/bin/zensical

$(DOCS_BIN):
	python3 -m venv .venv-docs && .venv-docs/bin/pip install -q zensical==0.1.3

# Reference pages from the code, then the site (strict: a broken link fails the build), then the
# hashes of the theme's inline scripts and styles for the console's docs CSP. --clean: no cache
# from an earlier build reaches the site that ships.
docs: $(DOCS_BIN) $(PY)
	$(PY) tools/gen_docs.py
	rm -rf site
	$(DOCS_BIN) build --strict --clean
	$(PY) tools/docs_csp.py site

# The same pages for the .deb, without the brand kit and the README's pictures (tools/docs_box.py): a box never
# shows them. Strict too: the page's removal must leave no broken link.
docs-box: $(DOCS_BIN) $(PY)
	$(PY) tools/gen_docs.py
	$(PY) tools/docs_box.py zensical-box.toml
	rm -rf site-box
	$(DOCS_BIN) build --strict --clean -f zensical-box.toml
	$(PY) tools/docs_csp.py site-box

$(PY):
	python3 -m venv .venv && .venv/bin/pip install -q -e '.[dev]'
	@if [ -n "$(WEB)" ]; then .venv/bin/pip install -q -e '.[web]' 2>/dev/null \
		|| .venv/bin/pip install -q -e '.[web-latest]'; fi

venv: $(PY)

test: $(PY)
	@if [ -n "$(WEB)" ] && ! $(PY) -c 'import fastapi' 2>/dev/null; then \
		.venv/bin/pip install -q -e '.[web]' 2>/dev/null || .venv/bin/pip install -q -e '.[web-latest]'; fi
	$(PY) -m pytest -q $(if $(T),tests/$(T).py)

# the agent's tests (tests/agent/, the swirlagent package; `make test` runs them with the rest)
test-agent: $(PY)
	$(PY) -m pytest -q tests/agent

lint: $(PY)
	@$(PY) -c 'import ruff' 2>/dev/null || .venv/bin/pip install -q -e '.[dev]'
	$(PY) -m ruff check

# both packages into dist/: swirlgate (builds the docs site first, needs the network once for Zensical)
# and swirlagent (the brain's agent: no docs, no network)
deb:
	bash packaging/build-deb.sh
	bash packaging/build-agent-deb.sh

# dev console on fake data: http://127.0.0.1:8000 (admin / swirlgate-dev); ARGS="--reset" to reseed
dev: $(PY)
	@if ! $(PY) -c 'import fastapi' 2>/dev/null; then \
		.venv/bin/pip install -q -e '.[web]' 2>/dev/null || .venv/bin/pip install -q -e '.[web-latest]'; fi
	$(PY) tools/devserver.py $(ARGS)
