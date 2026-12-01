"""Edit strings and numbers in real compiled programs, then run the patched copies."""
import importlib.util
import shutil
import subprocess
from pathlib import Path

import pytest

from decompx_core import textedit
from decompx_core.patcher import PatchError
from decompx_core.session import Session

pytestmark = pytest.mark.skipif(not (shutil.which("gcc") and shutil.which("g++")), reason="needs gcc and g++")

_spec = importlib.util.spec_from_file_location("examples_build", Path(__file__).parents[1] / "examples" / "build.py")
examples = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(examples)

LONG = "This replacement is much, much longer than the original text was"


@pytest.fixture(scope="module", params=["-O1", "-O2"])
def apps(request, tmp_path_factory):
    return examples.build(tmp_path_factory.mktemp("apps" + request.param), (request.param,))


def run(path, *args):
    done = subprocess.run([str(path), *args], capture_output=True, text=True, timeout=20)
    return done.returncode, done.stdout


def save(session, tmp_path, name="out.exe"):
    return session.patcher.save(tmp_path / name)


def string(session, text):
    (found,) = textedit.find_string(session.binary, text)
    return found.address


@pytest.mark.parametrize("new", ["Hi", "HELLO", "Hello, wonderful world!", LONG])
def test_tiny_any_length(apps, tmp_path, new):
    original = apps["tiny"].read_bytes()
    s = Session(apps["tiny"])
    textedit.set_string(s, string(s, "Hello"), new)
    assert run(save(s, tmp_path)) == (0, new + "\n")
    assert apps["tiny"].read_bytes() == original


def test_small_strings_and_numbers(apps, tmp_path):
    s = Session(apps["small"])
    textedit.set_string(s, string(s, "== Members Club =="), "== The Very Exclusive Members Club ==")
    textedit.set_string(s, string(s, "secret"), "a much longer password")
    textedit.set_string(s, string(s, "Too young"), "No")
    textedit.set_constant(s, s.function("bonus"), 1000, 5_000_000)
    out = save(s, tmp_path)
    assert run(out, "secret", "30")[0] == 1
    assert run(out, "a much longer password", "30") == (
        0, "== The Very Exclusive Members Club ==\nWelcome! Points: 5000030\n")
    assert run(out, "a much longer password", "5")[1].endswith("No\n")
    # Several moved strings share one added section.
    assert sum(sec.name == ".dcx" for sec in s.binary.sections) == 1


def test_big_pointer_tables_shared_and_wide(apps, tmp_path):
    s = Session(apps["big"])
    textedit.set_string(s, string(s, "Software"), "Software and cloud licences")  # pointer table
    textedit.set_string(s, string(s, "Mouse"), "Ergonomic vertical mouse")  # struct member
    textedit.set_string(s, string(s, "--------------------"), "=")
    textedit.set_string(s, string(s, "End of report"), "The report really does end here")  # UTF-16 on Windows
    code, out = run(save(s, tmp_path))
    assert code == 0
    for expected in ("[Software and cloud licences]", "Ergonomic vertical mouse", "\n=\n",
                     "The report really does end here"):
        assert expected in out, out


def test_edits_from_decompiled_code(apps, tmp_path):
    s = Session(apps["small"])
    func = s.function("main")
    before = 'int main() { puts("== Members Club =="); puts("Wrong password"); return 0; }'
    after = 'int main() { puts("== Gym =="); puts("That password is not right, sorry"); return 0; }'
    applied, problems = textedit.apply_code_edits(s, func, before, after)
    assert len(applied) == 2 and not problems, (applied, problems)
    out = save(s, tmp_path)
    assert run(out, "x") == (1, "== Gym ==\nThat password is not right, sorry\n")
    # Logic changes are reported, never silently dropped.
    applied, problems = textedit.apply_code_edits(s, func, after, after.replace("return 0", "return x + 1"))
    assert not applied and problems


def test_undo_redo_and_project_replay(apps, tmp_path):
    project = tmp_path / "p.dcx"
    s = Session(apps["tiny"], project)
    original = bytes(s.binary.data)
    textedit.set_string(s, string(s, "Hello"), LONG)
    edited = bytes(s.binary.data)
    assert len(edited) > len(original)
    s.patcher.undo()
    assert bytes(s.binary.data) == original and not any(x.name == ".dcx" for x in s.binary.sections)
    s.patcher.redo()
    assert bytes(s.binary.data) == edited
    s.save_patches()
    s.db.close()
    again = Session(apps["tiny"], project)
    assert bytes(again.binary.data) == edited
    again.patcher.undo()
    assert bytes(again.binary.data) == original


def test_undo_then_edit_again_and_reedit_patched_file(apps, tmp_path):
    s = Session(apps["small"])
    textedit.set_string(s, string(s, "Wrong password"), LONG)
    s.patcher.undo()  # the cached disassembly must follow the bytes
    textedit.set_string(s, string(s, "Wrong password"), LONG + "!")
    first = save(s, tmp_path, "first.exe")
    again = Session(first)
    textedit.set_string(again, string(again, LONG + "!"), LONG * 3)
    assert run(save(again, tmp_path, "second.exe"), "bad")[1].endswith(LONG * 3 + "\n")


def test_failures_change_nothing(apps):
    s = Session(apps["small"])
    original = bytes(s.binary.data)
    with pytest.raises(PatchError):
        textedit.set_constant(s, s.function("bonus"), 424242, 1)
    with pytest.raises(PatchError):
        textedit.set_string(s, s.binary.entry, "x")
    assert bytes(s.binary.data) == original


def test_tokenizer():
    tokens = textedit.tokenize('#include <x>\n// "no"\n/* "no" */\nf("a\\"b", 0x10u);')
    assert [t for k, t in tokens if k in ("string", "number")] == ['"a\\"b"', "0x10u"]
    assert textedit.literal_value('L"a\\n"') == "a\n"
