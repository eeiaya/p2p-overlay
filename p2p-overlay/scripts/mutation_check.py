"""Проверка самих тестов: ломает по одной ключевой защите и убеждается, что тесты падают.

    python scripts/mutation_check.py

Каждая «мутация» — это замена фрагмента кода в ВРЕМЕННОЙ копии проекта (исходники
не меняются). «Поймана» = хотя бы один тест упал. «ВЫЖИЛА» = тесты ничего не заметили,
то есть защита не покрыта тестами.
"""
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TESTS = ["tests.test_record", "tests.test_store", "tests.test_storage_integration"]

MUTATIONS = [
    ("подпись не проверяется", "src/overlay/dht/record.py",
     "    if len(rec.signature) != SIGNATURE_SIZE or not verify_signature(\n"
     "            rec.public_key, rec.signature, rec.signing_bytes()):\n"
     "        raise RecordError(BAD_SIGNATURE, \"signature does not verify\")",
     "    pass"),
    ("NodeID не сверяется с ключом", "src/overlay/dht/record.py",
     "    if (len(rec.node_id) != id_bits // 8\n"
     "            or node_id_from_public_key(rec.public_key, id_bits) != rec.node_id):\n"
     "        raise RecordError(ID_MISMATCH, \"node_id is not derived from public_key\")",
     "    pass"),
    ("срок действия не проверяется", "src/overlay/dht/record.py",
     "    if rec.expires_at <= now:\n        raise RecordError(EXPIRED, \"record has expired\")",
     "    pass"),
    ("размер записи не ограничен", "src/overlay/dht/record.py",
     "    if len(rec.signing_bytes()) + SIGNATURE_SIZE > limits.max_size:", "    if False:"),
    ("откат версии разрешён", "src/overlay/dht/store.py",
     "        if rec.order_key() > cur.order_key():", "        if True:"),
    ("истёкшая запись выдаётся", "src/overlay/dht/store.py",
     "        if rec is None or rec.expires_at <= now:", "        if rec is None:"),
    ("чужой владелец занимает ключ", "src/overlay/dht/store.py",
     "        if cur.node_id != rec.node_id:\n"
     "            return PutResult(PutStatus.REJECTED, ALIAS_CONFLICT)",
     "        if False:\n            pass"),
    ("ключ DHT не сверяется с записью", "src/overlay/node.py",
     "        if key not in rec.dht_keys(self.cfg.node_id_bits):\n"
     "            raise RecordError(KEY_MISMATCH, \"record may not be stored under this key\")",
     "        pass"),
    ("чужой ответ FIND_VALUE не проверяется", "src/overlay/node.py",
     "                rec = NodeRecord.from_wire(resp[\"record\"], self.cfg.node_id_bits)\n"
     "                self._check_record(key, rec)",
     "                rec = NodeRecord.from_wire(resp[\"record\"], self.cfg.node_id_bits)"),
    ("отказ хранителя «лечится» заменой", "src/overlay/node.py",
     "                    if not unreachable:\n                        refused += 1",
     "                    pass"),
]


def main() -> int:
    survived = []
    for name, rel, old, new in MUTATIONS:
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp) / "p"
            shutil.copytree(ROOT, work, ignore=shutil.ignore_patterns(
                "__pycache__", "state", "runs", "logs", ".git", ".venv"))
            target = work / rel
            text = target.read_text(encoding="utf-8")
            if old not in text:
                print(f"ПРОПУЩЕНА (фрагмент не найден, код изменился): {name}")
                survived.append(name)
                continue
            target.write_text(text.replace(old, new, 1), encoding="utf-8")
            r = subprocess.run([sys.executable, "-m", "unittest", *TESTS], cwd=work,
                               env={**os.environ, "PYTHONPATH": "src"},
                               capture_output=True, text=True, timeout=300)
        caught = r.returncode != 0
        print(("поймана   " if caught else "ВЫЖИЛА    ") + name)
        if not caught:
            survived.append(name)
    print("\nвсе мутации пойманы" if not survived else f"\nне пойманы: {survived}")
    return 0 if not survived else 1


if __name__ == "__main__":
    sys.exit(main())
