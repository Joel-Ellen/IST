from pathlib import Path

import yaml

conf = Path("/app/presidio_analyzer/conf")
for filename in ("default.yaml", "default_analyzer.yaml", "default_recognizers.yaml"):
    path = conf / filename
    settings = yaml.safe_load(path.read_text())
    if "supported_languages" in settings and "zh" not in settings["supported_languages"]:
        settings["supported_languages"].append("zh")
    if filename == "default.yaml":
        settings["models"].append({"lang_code": "zh", "model_name": "zh_core_web_sm"})
    path.write_text(yaml.safe_dump(settings, sort_keys=False))

