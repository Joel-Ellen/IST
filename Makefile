# CampusAegis 开发任务入口（Windows 用户等价脚本见 scripts/*.ps1）
PY ?= python

.PHONY: help install install-dev doctor lint type test api scaffold-check clean

help:
	@echo "make install      - 安装运行时依赖"
	@echo "make install-dev  - 安装开发依赖并以可编辑模式安装本包"
	@echo "make doctor       - 框架自检（配置/注册表/模块导入/指标）"
	@echo "make lint         - ruff 静态检查"
	@echo "make type         - mypy 类型检查"
	@echo "make test         - pytest 框架验证"
	@echo "make api          - 本地启动北向 API（附录 D）"

install:
	$(PY) -m pip install -r requirements.txt

install-dev:
	$(PY) -m pip install -r requirements-dev.txt
	$(PY) -m pip install -e .

doctor:
	$(PY) -m campus_aegis.cli doctor

lint:
	$(PY) -m ruff check src tests

type:
	$(PY) -m mypy src/campus_aegis

test:
	$(PY) -m pytest

api:
	$(PY) -m campus_aegis.cli serve --host 127.0.0.1 --port 8080

scaffold-check:
	$(PY) scripts/scaffold_check.py

clean:
	$(PY) -c "import shutil,pathlib;[shutil.rmtree(p,ignore_errors=True) for p in map(pathlib.Path,['.pytest_cache','.ruff_cache','.mypy_cache','build','dist'])]"