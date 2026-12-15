"""
Fase 4 (Model): entrenamiento, comparación y selección de modelos.

Procedimiento:

  0. Se verifica el peso del bloque de indicadores de seguridad (adoptado en
     la Tarea 1): se comparan w = 1, 2, 4, 8 junto con C, con validación
     cruzada agrupada de la regresión logística de detección sobre train.
  1. Se ajustan los hiperparámetros de tres algoritmos (regresión logística,
     SVM lineal y Random Forest) con búsqueda en rejilla y validación cruzada
     de 5 particiones sobre train, agrupando por `grupo` para que las variantes
     de una misma plantilla no queden a ambos lados de un pliegue.
  2. Se comparan los mejores de cada algoritmo sobre la partición de
     validación, en las dos etapas del modelo (detección y tipificación CWE).
  3. Se compara el entrenamiento con y sin el sobremuestreo de la fase Modify.
  4. Se comparan dos estrategias de asignación de etiquetas OWASP y se fijan
     los umbrales de decisión con validación.
  5. El modelo elegido se reentrena con train + val y se serializa en
     models/modelo.joblib. La partición de prueba no se usa en ningún paso:
     queda reservada para la fase Assess.

Uso:
    python scripts/entrenar.py
"""

import json
import sys
import time
import warnings
from datetime import date
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from scipy import sparse
from sklearn.base import clone
from sklearn.calibration import CalibratedClassifierCV
from sklearn.ensemble import RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (accuracy_score, f1_score, hamming_loss, precision_score,
                             recall_score, roc_auc_score)
from sklearn.model_selection import GridSearchCV, StratifiedGroupKFold, cross_val_score
from sklearn.multiclass import OneVsRestClassifier
from sklearn.svm import LinearSVC

RAIZ = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(RAIZ))
sys.path.insert(0, str(RAIZ / "scripts"))

import preprocesar  # noqa: E402
from vulnminer.catalogo import ETIQUETAS, NO_EVALUADAS  # noqa: E402
from vulnminer.modelo import ModeloVulnMiner, cargar_mapeo, etiquetas_de_cwe  # noqa: E402

PROCESADOS = RAIZ / "data" / "processed"
MODELOS = RAIZ / "models"
RESULTADOS = RAIZ / "reports" / "modelo"
SEMILLA = 42

warnings.filterwarnings("ignore", category=UserWarning)
warnings.filterwarnings("ignore", category=FutureWarning)


# ---------------------------------------------------------------------------
# Datos
# ---------------------------------------------------------------------------

def cargar():
    """Devuelve {particion: (X, df)} con las filas de df alineadas con X."""
    df = pd.read_csv(PROCESADOS / "dataset_limpio.csv", keep_default_na=False)
    datos = {}
    for p in ("train", "val", "test"):
        d = df[df["particion"] == p].reset_index(drop=True)
        X = sparse.load_npz(PROCESADOS / f"X_{p}.npz").tocsr()
        assert X.shape[0] == len(d), f"X_{p} y dataset_limpio no están alineados"
        datos[p] = (X, d)
    return datos


def balanceado(X, d):
    """Reproduce el sobremuestreo de la fase Modify conservando todas las columnas de df."""
    estrato = (d["categoria_vuln"] + "_" + d["vulnerable"].astype(str)).reset_index(drop=True)
    minimo = int(estrato.value_counts().median())
    return preprocesar.balancear(X, d, estrato, minimo)


def matriz_etiquetas(df):
    """Matriz binaria de las 20 etiquetas OWASP a partir de la columna `etiquetas`."""
    Y = pd.DataFrame(0, index=range(len(df)), columns=ETIQUETAS)
    for i, e in enumerate(df["etiquetas"]):
        for etiqueta in filter(None, e.split(";")):
            Y.loc[i, etiqueta] = 1
    return Y


def columnas_indicadores():
    """Posición de las columnas de indicadores en X y peso con que las generó el preprocesador."""
    pre = joblib.load(MODELOS / "preprocesador.joblib")
    return pre.output_indices_["ind"], (pre.transformer_weights or {}).get("ind", 1)


def reponderar(X, columnas, factor):
    """Multiplica las columnas indicadas por `factor` (para probar otros pesos sin reprocesar)."""
    escala = np.ones(X.shape[1])
    escala[columnas] = factor
    return sparse.csr_matrix(X @ sparse.diags(escala))


def comparar_pesos_indicadores(X, d, pesos=(1, 2, 4, 8), valores_c=(1, 10, 100)):
    """
    Paso 0. Validación cruzada agrupada de la detección con regresión logística
    para cada combinación de peso de indicadores y C, como en la Tarea 1. Las
    matrices ya traen el peso del preprocesador; aquí se reescalan para probar
    los demás. Random Forest no se incluye porque es invariante a la escala.
    """
    columnas, actual = columnas_indicadores()
    filas = []
    for w in pesos:
        Xw = reponderar(X, columnas, w / actual)
        for c in valores_c:
            lr = LogisticRegression(C=c, max_iter=5000, class_weight="balanced", random_state=SEMILLA)
            cv = cross_val_score(lr, Xw, d["vulnerable"], groups=d["grupo"], cv=validacion_cruzada(),
                                 scoring="f1", n_jobs=-1)
            filas.append({"peso": w, "C": c, "f1_cv": cv.mean(), "desv": cv.std(), "en_uso": w == actual})
    tabla = pd.DataFrame(filas).sort_values("f1_cv", ascending=False).reset_index(drop=True)
    return tabla, actual


# ---------------------------------------------------------------------------
# Algoritmos e hiperparámetros
# ---------------------------------------------------------------------------

def algoritmos():
    """Estimador base y rejilla de hiperparámetros de cada algoritmo."""
    return {
        "Regresion logistica": (
            LogisticRegression(max_iter=5000, class_weight="balanced", random_state=SEMILLA),
            {"C": [0.1, 1, 10, 100]},
        ),
        "SVM lineal": (
            LinearSVC(class_weight="balanced", max_iter=20000, random_state=SEMILLA),
            {"C": [0.01, 0.1, 1, 10]},
        ),
        "Random Forest": (
            RandomForestClassifier(n_estimators=300, class_weight="balanced_subsample",
                                   max_features="sqrt", min_samples_leaf=1,
                                   n_jobs=-1, random_state=SEMILLA),
            {"max_features": ["sqrt", 0.05], "min_samples_leaf": [1, 3]},
        ),
    }


def validacion_cruzada():
    return StratifiedGroupKFold(n_splits=5, shuffle=True, random_state=SEMILLA)


def ajustar(nombre, X, y, grupos, scoring):
    """Búsqueda en rejilla con validación cruzada agrupada. Devuelve el GridSearchCV ajustado."""
    estimador, rejilla = algoritmos()[nombre]
    gs = GridSearchCV(estimador, rejilla, scoring=scoring, cv=validacion_cruzada(),
                      n_jobs=-1, return_train_score=True)
    gs.fit(X, y, groups=grupos)
    return gs


def con_probabilidades(estimador, X, y):
    """
    Entrena el estimador. Si no produce probabilidades (SVM lineal), se calibra
    con validación cruzada interna para obtenerlas: la herramienta necesita una
    confianza interpretable para cada hallazgo.
    """
    if hasattr(estimador, "predict_proba"):
        return clone(estimador).fit(X, y)
    return CalibratedClassifierCV(clone(estimador), method="sigmoid", cv=3).fit(X, y)


def resumen_busqueda(gs):
    """Tabla con los resultados de cada combinación de hiperparámetros."""
    r = pd.DataFrame(gs.cv_results_)
    return (r[["params", "mean_train_score", "mean_test_score", "std_test_score", "mean_fit_time"]]
            .rename(columns={"mean_train_score": "train_cv", "mean_test_score": "val_cv",
                             "std_test_score": "desv_val_cv", "mean_fit_time": "segundos"})
            .sort_values("val_cv", ascending=False).reset_index(drop=True))


# ---------------------------------------------------------------------------
# Métricas
# ---------------------------------------------------------------------------

def metricas_binario(y, p, umbral=0.5):
    pred = (p >= umbral).astype(int)
    return {
        "precision": precision_score(y, pred, zero_division=0),
        "recall": recall_score(y, pred, zero_division=0),
        "f1": f1_score(y, pred, zero_division=0),
        "exactitud": accuracy_score(y, pred),
        "auc_roc": roc_auc_score(y, p),
    }


def metricas_cwe(y, pred):
    return {
        "exactitud": accuracy_score(y, pred),
        "f1_macro": f1_score(y, pred, average="macro", zero_division=0),
        "f1_ponderado": f1_score(y, pred, average="weighted", zero_division=0),
    }


def etiquetas_evaluables(Y_train):
    """Etiquetas con ejemplos positivos en entrenamiento y que no se declararon no evaluadas."""
    return [e for e in ETIQUETAS if Y_train[e].sum() > 0 and e not in NO_EVALUADAS]


def metricas_multietiqueta(Y_true, Y_pred, etiquetas):
    yt, yp = Y_true[etiquetas].to_numpy(), Y_pred[etiquetas].to_numpy()
    con_soporte = yt.sum(axis=0) > 0
    return {
        "f1_micro": f1_score(yt, yp, average="micro", zero_division=0),
        "f1_macro": f1_score(yt[:, con_soporte], yp[:, con_soporte], average="macro", zero_division=0),
        "precision_macro": precision_score(yt[:, con_soporte], yp[:, con_soporte], average="macro",
                                           zero_division=0),
        "recall_macro": recall_score(yt[:, con_soporte], yp[:, con_soporte], average="macro",
                                     zero_division=0),
        # en muestras sin etiquetas reales ni predichas (código seguro bien clasificado) F1 = 1
        "f1_muestras": f1_score(yt, yp, average="samples", zero_division=1),
        "hamming": hamming_loss(yt, yp),
        "coincidencia_exacta": accuracy_score(yt, yp),
    }


# ---------------------------------------------------------------------------
# Asignación de etiquetas OWASP
# ---------------------------------------------------------------------------

def etiquetas_via_cwe(p_vul, p_cwe, clases, mapeo, umbral_vul, umbral_cat):
    """Estrategia A: etiqueta OWASP derivada del CWE predicho, con estado pendiente si la confianza es baja."""
    Y = pd.DataFrame(0, index=range(len(p_vul)), columns=ETIQUETAS)
    pendientes = 0
    for i, (pv, fila) in enumerate(zip(p_vul, p_cwe)):
        if pv < umbral_vul:
            continue
        j = int(np.argmax(fila))
        if fila[j] < umbral_cat:
            pendientes += 1
            continue
        for e in etiquetas_de_cwe(clases[j], mapeo):
            Y.loc[i, e] = 1
    return Y, pendientes


def etiquetas_directas(p_vul, P_etq, etiquetas, umbral_vul, umbral_etq=0.5):
    """Estrategia B: un clasificador por etiqueta OWASP (uno contra el resto) sobre los vulnerables."""
    Y = pd.DataFrame(0, index=range(len(p_vul)), columns=ETIQUETAS)
    pendientes = 0
    for i, (pv, fila) in enumerate(zip(p_vul, P_etq)):
        if pv < umbral_vul:
            continue
        activas = [e for e, p in zip(etiquetas, fila) if p >= umbral_etq]
        if not activas:
            pendientes += 1
        for e in activas:
            Y.loc[i, e] = 1
    return Y, pendientes


def curva_umbral_categoria(y_cwe, p_cwe, clases, umbrales):
    """Para cada umbral: fracción de casos a los que se asigna CWE y exactitud entre los asignados."""
    conf = p_cwe.max(axis=1)
    pred = clases[p_cwe.argmax(axis=1)]
    filas = []
    for u in umbrales:
        asignados = conf >= u
        exactitud = (pred[asignados] == y_cwe[asignados]).mean() if asignados.any() else np.nan
        filas.append({"umbral": u, "cobertura": asignados.mean(), "exactitud_asignados": exactitud})
    return pd.DataFrame(filas)


def elegir_umbral_categoria(curva, exactitud_objetivo=0.95):
    """Menor umbral cuya exactitud entre asignados alcanza el objetivo (máxima cobertura)."""
    ok = curva[curva["exactitud_asignados"] >= exactitud_objetivo]
    fila = ok.iloc[0] if len(ok) else curva.loc[curva["exactitud_asignados"].idxmax()]
    return float(fila["umbral"])


def elegir_umbral_vulnerable(y, p, umbrales=np.arange(0.30, 0.71, 0.05)):
    """Umbral que maximiza F1 de la clase vulnerable en validación."""
    f1s = [f1_score(y, (p >= u).astype(int), zero_division=0) for u in umbrales]
    return float(round(umbrales[int(np.argmax(f1s))], 2)), pd.DataFrame({"umbral": umbrales, "f1": f1s})


# ---------------------------------------------------------------------------
# Procedimiento completo
# ---------------------------------------------------------------------------

def comparar_algoritmos(X, y, grupos, X_val, y_val, scoring, binario):
    """Ajusta los tres algoritmos y los evalúa en validación. Devuelve tabla y modelos."""
    filas, modelos, busquedas = [], {}, {}
    for nombre in algoritmos():
        t0 = time.time()
        gs = ajustar(nombre, X, y, grupos, scoring)
        modelo = con_probabilidades(gs.best_estimator_, X, y)
        segundos = time.time() - t0
        if binario:
            m = metricas_binario(y_val, modelo.predict_proba(X_val)[:, 1])
        else:
            m = metricas_cwe(y_val, modelo.predict(X_val))
        filas.append({"algoritmo": nombre, "mejores_hiperparametros": gs.best_params_,
                      "cv_train": gs.cv_results_["mean_train_score"][gs.best_index_],
                      "cv_val": gs.best_score_, **{f"val_{k}": v for k, v in m.items()},
                      "segundos": segundos})
        modelos[nombre], busquedas[nombre] = modelo, gs
    return pd.DataFrame(filas), modelos, busquedas


def seleccionar(datos, verbose=False):
    """
    Pasos 1 a 4: búsqueda de hiperparámetros, comparación de algoritmos,
    efecto del sobremuestreo, umbrales y estrategia de asignación de etiquetas.
    Solo usa train y val. Devuelve un diccionario con todas las tablas y modelos.
    """
    X_tr, d_tr = datos["train"]
    X_va, d_va = datos["val"]
    mapeo = cargar_mapeo()
    mostrar = print if verbose else (lambda *a, **k: None)

    # 0. Peso del bloque de indicadores
    tabla_pesos, peso = comparar_pesos_indicadores(X_tr, d_tr)
    mostrar(f"Peso de los indicadores (en uso: {peso})\n", tabla_pesos.round(3).to_string(), "\n")
    mejor_peso = int(tabla_pesos.iloc[0]["peso"])
    if mejor_peso != peso:
        mostrar(f"AVISO: la validación cruzada prefiere peso {mejor_peso}; cambiar PESO_INDICADORES en "
                "vulnminer/features.py y volver a ejecutar preprocesar.py")

    # 1-2. Detección (binaria)
    tabla_bin, modelos_bin, busq_bin = comparar_algoritmos(
        X_tr, d_tr["vulnerable"], d_tr["grupo"], X_va, d_va["vulnerable"], "f1", binario=True)
    mostrar("Detección (vulnerable / no vulnerable)\n", tabla_bin.to_string(), "\n")
    # El umbral de decisión se ajusta después, así que se elige por AUC-ROC, que no
    # depende del umbral y mide si la probabilidad ordena bien los casos.
    mejor_bin = tabla_bin.sort_values(["val_auc_roc", "val_f1"], ascending=False).iloc[0]["algoritmo"]

    # 1-2. Tipificación (CWE)
    tabla_cwe, modelos_cwe, busq_cwe = comparar_algoritmos(
        X_tr, d_tr["cwe"], d_tr["grupo"], X_va, d_va["cwe"], "f1_macro", binario=False)
    mostrar("Tipificación (CWE)\n", tabla_cwe.to_string(), "\n")
    mejor_cwe = tabla_cwe.sort_values(["val_f1_macro", "val_exactitud"], ascending=False).iloc[0]["algoritmo"]

    # 3. Con y sin sobremuestreo
    X_bal, d_bal = balanceado(X_tr, d_tr)
    hp_bin = tabla_bin.set_index("algoritmo").loc[mejor_bin, "mejores_hiperparametros"]
    hp_cwe = tabla_cwe.set_index("algoritmo").loc[mejor_cwe, "mejores_hiperparametros"]
    base_bin = clone(algoritmos()[mejor_bin][0]).set_params(**hp_bin)
    base_cwe = clone(algoritmos()[mejor_cwe][0]).set_params(**hp_cwe)
    bal_bin = con_probabilidades(base_bin, X_bal, d_bal["vulnerable"])
    bal_cwe = con_probabilidades(base_cwe, X_bal, d_bal["cwe"])
    tabla_bal = pd.DataFrame([
        {"entrenamiento": "original", "etapa": "deteccion (F1)",
         "val": metricas_binario(d_va["vulnerable"], modelos_bin[mejor_bin].predict_proba(X_va)[:, 1])["f1"]},
        {"entrenamiento": "sobremuestreado", "etapa": "deteccion (F1)",
         "val": metricas_binario(d_va["vulnerable"], bal_bin.predict_proba(X_va)[:, 1])["f1"]},
        {"entrenamiento": "original", "etapa": "tipificacion (F1 macro)",
         "val": metricas_cwe(d_va["cwe"], modelos_cwe[mejor_cwe].predict(X_va))["f1_macro"]},
        {"entrenamiento": "sobremuestreado", "etapa": "tipificacion (F1 macro)",
         "val": metricas_cwe(d_va["cwe"], bal_cwe.predict(X_va))["f1_macro"]},
    ])
    mostrar("Efecto del sobremuestreo\n", tabla_bal.to_string(), "\n")
    usar_bal = {
        "deteccion": bool(tabla_bal.iloc[1]["val"] > tabla_bal.iloc[0]["val"]),
        "tipificacion": bool(tabla_bal.iloc[3]["val"] > tabla_bal.iloc[2]["val"]),
    }
    clf_bin = bal_bin if usar_bal["deteccion"] else modelos_bin[mejor_bin]
    clf_cwe = bal_cwe if usar_bal["tipificacion"] else modelos_cwe[mejor_cwe]

    # 4. Umbrales y estrategias de asignación de etiquetas
    p_vul_va = clf_bin.predict_proba(X_va)[:, 1]
    p_cwe_va = clf_cwe.predict_proba(X_va)
    umbral_vul, curva_vul = elegir_umbral_vulnerable(d_va["vulnerable"], p_vul_va)
    # el umbral de categoría solo se aplica a fragmentos vulnerables, así que se fija con ellos
    vul_va = (d_va["vulnerable"] == 1).to_numpy()
    curva_cat = curva_umbral_categoria(d_va["cwe"].to_numpy()[vul_va], p_cwe_va[vul_va], clf_cwe.classes_,
                                       np.round(np.arange(0.10, 0.91, 0.05), 2))
    umbral_cat = elegir_umbral_categoria(curva_cat)

    Y_tr, Y_va = matriz_etiquetas(d_tr), matriz_etiquetas(d_va)
    evaluables = etiquetas_evaluables(Y_tr)
    Y_a, pend_a = etiquetas_via_cwe(p_vul_va, p_cwe_va, clf_cwe.classes_, mapeo, umbral_vul, umbral_cat)
    vul = d_tr["vulnerable"] == 1
    ovr = OneVsRestClassifier(LogisticRegression(max_iter=5000, class_weight="balanced", C=10))
    ovr.fit(X_tr[vul.to_numpy()], Y_tr.loc[vul, evaluables])
    Y_b, pend_b = etiquetas_directas(p_vul_va, ovr.predict_proba(X_va), evaluables, umbral_vul)
    tabla_estrategias = pd.DataFrame([
        {"estrategia": "A: CWE predicho + tabla CWE-OWASP", **metricas_multietiqueta(Y_va, Y_a, evaluables),
         "pendientes": pend_a},
        {"estrategia": "B: un clasificador por etiqueta OWASP", **metricas_multietiqueta(Y_va, Y_b, evaluables),
         "pendientes": pend_b},
    ])
    mostrar(f"Umbral vulnerable {umbral_vul}, umbral categoría {umbral_cat}")
    mostrar("Estrategias de asignación de etiquetas\n", tabla_estrategias.to_string(), "\n")

    return {
        "tabla_pesos": tabla_pesos, "peso_indicadores": peso,
        "tabla_bin": tabla_bin, "modelos_bin": modelos_bin, "busq_bin": busq_bin, "mejor_bin": mejor_bin,
        "tabla_cwe": tabla_cwe, "modelos_cwe": modelos_cwe, "busq_cwe": busq_cwe, "mejor_cwe": mejor_cwe,
        "hp_bin": hp_bin, "hp_cwe": hp_cwe, "base_bin": base_bin, "base_cwe": base_cwe,
        "tabla_bal": tabla_bal, "usar_bal": usar_bal, "clf_bin": clf_bin, "clf_cwe": clf_cwe,
        "umbral_vul": umbral_vul, "curva_vul": curva_vul, "umbral_cat": umbral_cat, "curva_cat": curva_cat,
        "evaluables": evaluables, "tabla_estrategias": tabla_estrategias, "mapeo": mapeo,
    }


def entrenar_final(datos, sel):
    """Paso 5: reentrena la configuración elegida con train + val y guarda modelo y resultados."""
    RESULTADOS.mkdir(parents=True, exist_ok=True)
    X_tr, d_tr = datos["train"]
    X_va, d_va = datos["val"]
    X_final = sparse.vstack([X_tr, X_va]).tocsr()
    d_final = pd.concat([d_tr, d_va], ignore_index=True)
    X_final_bal, d_final_bal = balanceado(X_final, d_final)

    def datos_etapa(etapa, columna):
        if sel["usar_bal"][etapa]:
            return X_final_bal, d_final_bal[columna]
        return X_final, d_final[columna]

    final_bin = con_probabilidades(sel["base_bin"], *datos_etapa("deteccion", "vulnerable"))
    final_cwe = con_probabilidades(sel["base_cwe"], *datos_etapa("tipificacion", "cwe"))

    metadatos = {
        "fecha_entrenamiento": date.today().isoformat(),
        "peso_indicadores": sel["peso_indicadores"],
        "deteccion": {"algoritmo": sel["mejor_bin"], "hiperparametros": sel["hp_bin"],
                      "sobremuestreo": sel["usar_bal"]["deteccion"]},
        "tipificacion": {"algoritmo": sel["mejor_cwe"], "hiperparametros": sel["hp_cwe"],
                         "sobremuestreo": sel["usar_bal"]["tipificacion"]},
        "asignacion_etiquetas": "CWE predicho + data/mapeo_cwe_owasp.csv",
        "datos_entrenamiento": "train + val",
        "registros_entrenamiento": int(X_final.shape[0]),
        "etiquetas_evaluables": sel["evaluables"],
        "no_evaluadas": NO_EVALUADAS,
    }
    modelo = ModeloVulnMiner(joblib.load(MODELOS / "preprocesador.joblib"), final_bin, final_cwe,
                             sel["mapeo"], umbral_vulnerable=sel["umbral_vul"],
                             umbral_categoria=sel["umbral_cat"], metadatos=metadatos)
    modelo.guardar()

    a_json = lambda t: json.loads(t.to_json(orient="records"))
    resultados = {
        "peso_indicadores": a_json(sel["tabla_pesos"]),
        "deteccion": a_json(sel["tabla_bin"]),
        "tipificacion": a_json(sel["tabla_cwe"]),
        "sobremuestreo": a_json(sel["tabla_bal"]),
        "estrategias": a_json(sel["tabla_estrategias"]),
        "umbral_vulnerable": sel["umbral_vul"],
        "umbral_categoria": sel["umbral_cat"],
        "modelo_final": metadatos,
    }
    (RESULTADOS / "resultados_model.json").write_text(
        json.dumps(resultados, indent=2, ensure_ascii=False, default=str), encoding="utf-8")
    return modelo


def main():
    datos = cargar()
    sel = seleccionar(datos, verbose=True)
    entrenar_final(datos, sel)
    print("Modelo guardado en", MODELOS / "modelo.joblib")


if __name__ == "__main__":
    main()
