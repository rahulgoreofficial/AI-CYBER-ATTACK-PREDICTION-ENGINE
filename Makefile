# CyberShield AI — Reproducible Research & Lab Makefile

PYTHON ?= venv/Scripts/python.exe

.PHONY: reproduce reproduce-quick figures latex test-no-leak

reproduce:
	$(PYTHON) research/reproduce.py

reproduce-quick:
	$(PYTHON) research/reproduce.py --quick --work-dir research/outputs/_quick_smoke

figures:
	$(PYTHON) -m research.make_figures --in research/outputs/results_summary.json --out research/outputs/figures

latex:
	$(PYTHON) -m research.export_latex_tables

test-no-leak:
	$(PYTHON) tools/check_no_leak.py
