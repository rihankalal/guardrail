import openpyxl

import export_logs_live


def test_export_has_every_log_and_cannot_run_a_typed_formula(api, tmp_path, monkeypatch):
    monkeypatch.setattr(export_logs_live, "FILENAME", str(tmp_path / "export.xlsx"))
    api.post("/login", json={"username": "=1+1\x07", "password": "x"})
    export_logs_live.export_once()
    book = openpyxl.load_workbook(tmp_path / "export.xlsx")
    assert book.sheetnames == ["Questions", "Logins", "Document alerts"]
    cell = book["Logins"]["B2"]
    assert (cell.value, cell.data_type) == ("'=1+1", "s")
