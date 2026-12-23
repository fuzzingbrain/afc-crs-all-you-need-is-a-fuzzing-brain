"""The language is the user's to say: one of a few names, and never guessed."""

import json

import pytest

from fbv3 import cli
from fbv3.common.config import ConfigError, Task


def task(**values):
    return Task.from_dict({"name": "p", "project": "p", "source_dir": "src", "backend": "claude", "stages": ["threat_model_discovery"], **values})


@pytest.mark.parametrize("given,kept", [("c", "c"), ("c++", "c++"), ("cpp", "c++"), ("java", "java"), ("jvm", "jvm")])
def test_each_name_is_accepted(given, kept):
    assert task(language=given).language == kept


@pytest.mark.parametrize("values", [{}, {"language": ""}, {"language": "auto"}, {"language": "rust"}])
def test_a_missing_or_unknown_language_says_what_to_write(values):
    with pytest.raises(ConfigError, match="--language c, --language cpp .* --language jvm"):
        task(**values)


@pytest.mark.parametrize("target", [
    ["https://github.com/zserge/jsmn.git"], ["."], ["--project", "p", "--image", "i"],
    ["--project", "p", "--prebuilt", "out", "--binary", "fuzz"]])
def test_no_way_to_name_a_target_starts_without_it(target, capsys):
    assert cli.main(["scan", *target]) == 2
    assert "the language is missing" in capsys.readouterr().err


def test_a_task_file_can_set_it_and_the_command_line_wins(tmp_path):
    saved = tmp_path / "task.json"
    saved.write_text(json.dumps({"project": "p", "image": "i", "language": "jvm", "backend": "claude,codex"}))
    def parse(*more):
        return cli.task_from_args(cli.build_parser().parse_args(["scan", str(saved), *more]))
    assert parse().language == "jvm" and parse("--language", "cpp").language == "c++"
