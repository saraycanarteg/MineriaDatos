"""
Pruebas del modo CI de VulnMiner: códigos de salida 0, 1 y 2, modo diff,
política, excepciones e integridad del modelo.

    pip install -e ".[dev]"
    pytest tests/vulnminer
"""

import json
import shutil
from pathlib import Path

import pytest

from vulnminer.cli import main
from vulnminer.modelo import RUTA_MODELO, registrar_hash

RAIZ = Path(__file__).resolve().parents[2]
LIMPIO = Path(__file__).parent / "proyectos" / "limpio"
PARCHES = RAIZ / "ejemplos" / "parches-e02"
POLITICA = RAIZ / "security" / "politica.yml"


def escanear(proyecto, salida, *extra):
    with pytest.raises(SystemExit) as fin:
        main(["scan", str(proyecto), "--format", "json", "--output", str(salida), "--max-console", "1",
              "--policy", str(POLITICA), *extra])
    reporte = salida / "analisis.json"
    return fin.value.code, json.loads(reporte.read_text(encoding="utf-8")) if reporte.exists() else None


@pytest.fixture(autouse=True)
def _cwd(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)


@pytest.fixture
def proyecto(tmp_path):
    destino = tmp_path / "proyecto"
    shutil.copytree(LIMPIO, destino)
    return destino


def agregar_parche(proyecto, nombre):
    routers = proyecto / "services" / "pedidos-service" / "app" / "routers"
    routers.mkdir(exist_ok=True)
    shutil.copy(PARCHES / nombre, routers / nombre)
    return f"services/pedidos-service/app/routers/{nombre}"


def test_codigo_0_proyecto_limpio(proyecto, tmp_path):
    codigo, r = escanear(proyecto, tmp_path / "rep")
    assert codigo == 0
    assert r["resultado"]["estado"] == "APROBADO"
    assert r["resultado"]["bloqueantes"] == 0
    assert all(not h["bloqueante"] for h in r["hallazgos"])


@pytest.mark.parametrize("parche, cwe", [
    ("reportes_pickle.py", "CWE-502"),
    ("pedidos_asignacion.py", "CWE-915"),
    ("facturas_comando.py", "CWE-78"),
])
def test_codigo_1_parche_vulnerable(proyecto, tmp_path, parche, cwe):
    ruta = agregar_parche(proyecto, parche)
    codigo, r = escanear(proyecto, tmp_path / "rep")
    assert codigo == 1
    assert r["resultado"]["estado"] == "RECHAZADO"
    bloqueantes = [h for h in r["hallazgos"] if h["bloqueante"]]
    assert any(h["ruta_en_proyecto"] == ruta and h["cwe"]["id"] == cwe for h in bloqueantes)
    assert all(h["severidad"] in ("Critica", "Alta") for h in bloqueantes)


def test_e10_correccion_en_el_mismo_archivo(proyecto, tmp_path):
    """E02 y E10: el mismo archivo con pickle bloquea y con JSON validado pasa."""
    ruta = agregar_parche(proyecto, "reportes_pickle.py")
    assert escanear(proyecto, tmp_path / "rep1")[0] == 1
    shutil.copy(PARCHES / "reportes_pickle_corregido.py", proyecto / ruta)
    codigo, r = escanear(proyecto, tmp_path / "rep2")
    assert codigo == 0
    assert not any(h["ruta_en_proyecto"] == ruta for h in r["hallazgos"])


def test_modo_diff_analiza_solo_los_cambios(proyecto, tmp_path):
    ruta = agregar_parche(proyecto, "reportes_pickle.py")
    cambios = tmp_path / "cambios.txt"

    cambios.write_text("services/productos-service/app/routers/endpoints.py\n", encoding="utf-8")
    codigo, r = escanear(proyecto, tmp_path / "rep1", "--changed-files", str(cambios))
    assert codigo == 0
    assert r["resumen"]["archivos_analizados"] == 1
    assert r["resumen"]["microservicios"] == 3          # el contexto sigue siendo el proyecto completo

    cambios.write_text(f"{ruta}\n", encoding="utf-8")
    codigo, r = escanear(proyecto, tmp_path / "rep2", "--changed-files", str(cambios),
                         "--commit", "a8c42f1", "--pr", "12", "--author", "saray",
                         "--source", "feature/reportes", "--target", "dev")
    assert codigo == 1
    assert r["contexto"]["modo"] == "diff"
    assert r["contexto"]["commit"] == "a8c42f1"
    assert r["contexto"]["rama_origen"] == "feature/reportes"
    assert r["contexto"]["archivos_cambiados"] == [ruta]


def test_excepcion_justificada_no_bloquea(proyecto, tmp_path):
    ruta = agregar_parche(proyecto, "reportes_pickle.py")
    (proyecto / "security").mkdir()
    (proyecto / "security" / "excepciones.yml").write_text(
        f"excepciones:\n  - archivo: {ruta}\n    cwe: CWE-502\n"
        f"    justificacion: Datos firmados por un servicio interno\n", encoding="utf-8")
    codigo, r = escanear(proyecto, tmp_path / "rep")
    assert codigo == 0
    assert r["resultado"]["exceptuados"] >= 1


def test_codigo_2_modelo_alterado(tmp_path, proyecto):
    """E08: si el .joblib no coincide con models/modelo.sha256, no se carga y se bloquea."""
    modelos = tmp_path / "models"
    modelos.mkdir()
    copia = modelos / "modelo.joblib"
    shutil.copy(RUTA_MODELO, copia)
    registrar_hash(copia)
    with open(copia, "r+b") as f:          # un byte cambiado al final del archivo
        f.seek(-1, 2)
        ultimo = f.read(1)
        f.seek(-1, 2)
        f.write(bytes([ultimo[0] ^ 0xFF]))
    codigo, r = escanear(proyecto, tmp_path / "rep", "--model", str(copia))
    assert codigo == 2
    assert r["resultado"]["estado"] == "ERROR"
    assert "integridad" in r["resultado"]["motivo"]


def test_codigo_2_politica_invalida(proyecto, tmp_path):
    mala = tmp_path / "politica.yml"
    mala.write_text("bloquear:\n  severidades: [Crítica]\n", encoding="utf-8")
    with pytest.raises(SystemExit) as fin:
        main(["scan", str(proyecto), "--format", "json", "--output", str(tmp_path / "rep"), "--policy", str(mala)])
    assert fin.value.code == 2
    r = json.loads((tmp_path / "rep" / "analisis.json").read_text(encoding="utf-8"))
    assert r["resultado"]["estado"] == "ERROR"


def test_codigo_2_ruta_inexistente(tmp_path):
    with pytest.raises(SystemExit) as fin:
        main(["scan", str(tmp_path / "no-existe"), "--format", "json", "--output", str(tmp_path / "rep")])
    assert fin.value.code == 2


def test_codigo_2_salida_fuera_del_directorio(proyecto):
    """Si ni el reporte de error se puede escribir, el código sigue siendo 2 y no 1."""
    with pytest.raises(SystemExit) as fin:
        main(["scan", str(proyecto), "--format", "json", "--output", "../fuera", "--policy", str(POLITICA)])
    assert fin.value.code == 2
