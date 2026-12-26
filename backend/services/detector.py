from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
import sys
from typing import Any
import joblib
import numpy as np
import pandas as pd
from rdflib import Graph, Namespace

# Đảm bảo import được từ thư mục gốc dự án (D:\HK7\DATN\Phishing_Ontology)
PROJECT_ROOT = Path(__file__).resolve().parents[2]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from src.feature_extractor import (
    STATIC_FEATURE_KEYS,
    extract_static_features,
    load_tld_lookup,
)

INDICATOR_WEIGHTS: dict[str, int] = {
    "DirectIPUsageIndicator": 9,
    "ObfuscationIndicator": 9,
    "InsecureProtocolIndicator": 6,
    "AbnormalLengthIndicator": 5,
    "HighSpecialCharIndicator": 6,
    "HighDigitDensityIndicator": 5,
    "LowSimilarityIndicator": 7,
    "SuspiciousTLDIndicator": 7,
}

# thêm mới:
DEFAULT_COUNT_COLS = [
    "URLLength",
    "DomainLength",
    "NoOfLettersInURL",
    "NoOfOtherSpecialCharsInURL",
    "NoOfDegitsInURL",
]


def _set_n_jobs_one(estimator: Any) -> None:
    if estimator is None:
        return
    if hasattr(estimator, "n_jobs"):
        estimator.n_jobs = 1
    if hasattr(estimator, "steps"):
        for _, step in estimator.steps:
            _set_n_jobs_one(step)
    if hasattr(estimator, "estimators_"):
        for est in estimator.estimators_:
            _set_n_jobs_one(est)

# end thêm moi
def map_risk_level_to_db(risk_level_detail: str) -> str:
    """Ánh xạ 4 mức Ontology/UI sang 3 mức cột PostgreSQL url_scans.risk_level."""
    mapping = {"Low": "low", "Medium": "medium", "High": "high", "Critical": "high"}
    normalized = risk_level_detail.strip().capitalize()
    if normalized not in mapping:
        raise ValueError(f"Unsupported risk_level_detail: {risk_level_detail}")
    return mapping[normalized]


@dataclass
class DetectionResult:
    url: str
    domain_name: str
    is_domain_ip: bool
    sub_domain_count: int
    ml_prob: float
    rf_prob: float | None
    lr_prob: float | None
    threshold: float
    model_version: str
    verdict: str  # "phishing" | "safe"
    risk_level_detail: str  # "Low" | "Medium" | "High" | "Critical"
    risk_level: str  # "low" | "medium" | "high"
    features: dict[str, float] = field(default_factory=dict)
    triggered_indicators: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "url": self.url,
            "domain_name": self.domain_name,
            "is_domain_ip": self.is_domain_ip,
            "sub_domain_count": self.sub_domain_count,
            "ml_prob": round(self.ml_prob, 6),
            "rf_prob": round(self.rf_prob, 6) if self.rf_prob is not None else None,
            "lr_prob": round(self.lr_prob, 6) if self.lr_prob is not None else None,
            "threshold": self.threshold,
            "model_version": self.model_version,
            "verdict": self.verdict,
            "risk_level_detail": self.risk_level_detail,
            "risk_level": self.risk_level,
            "features": self.features,
            "triggered_indicators": self.triggered_indicators,
        }



# sửa lại
class PhishingDetector:
    def __init__(
        self,
        models_dir: str | Path | None = None,
        threshold: float | None = None,       # [SỬA] cho phép None để đọc từ bundle
        model_version: str | None = None,    # [SỬA] cho phép None để đọc model_name từ bundle
        rf_weight: float = 1.0,
        phishing_class_index: int = 0,  # PhiUSIIL gốc: 0 = Phishing, 1 = Legitimate
        include_lr_in_ensemble: bool = False,
    ) -> None:
        self.rf_weight = float(rf_weight)
        self.phishing_class_index = int(phishing_class_index)
        self.include_lr_in_ensemble = bool(include_lr_in_ensemble)

        base_dir = Path(models_dir) if models_dir else (PROJECT_ROOT / "models")
        self.tld_lookup = load_tld_lookup(base_dir / "tld_lookup.json")

        rf_path = base_dir / "random_forest.joblib"
        lr_path = base_dir / "logistic_regression.joblib"
        scaler_path = base_dir / "scaler.joblib"

        raw_rf = joblib.load(rf_path) if rf_path.exists() else None
        raw_lr = joblib.load(lr_path) if lr_path.exists() else None
        shared_scaler = joblib.load(scaler_path) if scaler_path.exists() else None

        self.rf_model, self.rf_scaler, self.rf_features = self._unpack_artifact(raw_rf)
        self.lr_model, self.lr_scaler, self.lr_features = self._unpack_artifact(raw_lr)
        _set_n_jobs_one(self.rf_model)  # [MỚI] giảm nhiễu cảnh báo parallel
        _set_n_jobs_one(self.lr_model)  # [MỚI]

        self.lr_medians = raw_lr.get("medians") or {} if isinstance(raw_lr, dict) else {}
        self.rf_medians = raw_rf.get("medians") or {} if isinstance(raw_rf, dict) else {}

        # [MỚI] Đọc cấu hình tiền xử lý đồng bộ với retrain_from_extractor.py
        self.rf_prep_mode = raw_rf.get("prep_mode") if isinstance(raw_rf, dict) else None
        self.lr_prep_mode = raw_lr.get("prep_mode") if isinstance(raw_lr, dict) else None
        self.rf_count_cols = (raw_rf.get("count_cols") if isinstance(raw_rf, dict) else None) or DEFAULT_COUNT_COLS
        self.lr_count_cols = (raw_lr.get("count_cols") if isinstance(raw_lr, dict) else None) or DEFAULT_COUNT_COLS

        # [SỬA] Ưu tiên tham số truyền vào; nếu None thì lấy threshold/model_name từ bundle
        bundle_th = None
        if isinstance(raw_rf, dict) and raw_rf.get("threshold") is not None:
            bundle_th = float(raw_rf["threshold"])
        elif isinstance(raw_lr, dict) and raw_lr.get("threshold") is not None:
            bundle_th = float(raw_lr["threshold"])
        self.threshold = float(threshold) if threshold is not None else (bundle_th if bundle_th is not None else 0.45)

        bundle_ver = raw_rf.get("model_name") if isinstance(raw_rf, dict) else None
        self.model_version = model_version or (str(bundle_ver) if bundle_ver else "Ensemble_RF_LR_v1")

        if self.lr_scaler is None:
            self.lr_scaler = shared_scaler if hasattr(shared_scaler, "transform") else None

   
    @staticmethod
    def _unpack_artifact(loaded_obj: Any) -> tuple[Any, Any, list[str] | None]:
        if loaded_obj is None:
            return None, None, None

        model = loaded_obj
        scaler = None
        feature_names = None

        if isinstance(loaded_obj, dict):
            for key in ("model", "estimator", "classifier", "clf", "pipeline", "lr_model", "rf_model"):
                if key in loaded_obj and hasattr(loaded_obj[key], "predict"):
                    model = loaded_obj[key]
                    break
            else:
                for val in loaded_obj.values():
                    if hasattr(val, "predict"):
                        model = val
                        break
                else:
                    raise ValueError(
                        f"Không tìm thấy đối tượng mô hình trong dict keys: {list(loaded_obj.keys())}"
                    )

            for skey in ("scaler", "standard_scaler", "preprocessor"):
                if skey in loaded_obj and hasattr(loaded_obj[skey], "transform"):
                    scaler = loaded_obj[skey]
                    break

            for fkey in ("feature_cols", "feature_names", "features", "columns"):
                if fkey in loaded_obj and loaded_obj[fkey] is not None:
                    feature_names = list(loaded_obj[fkey])
                    break

        if feature_names is None and hasattr(model, "feature_names_in_"):
            feature_names = list(model.feature_names_in_)

        return model, scaler, feature_names

    def detect_indicators(self, features: dict[str, float]) -> list[str]:
        """Đối chiếu 22 đặc trưng tĩnh để kích hoạt các dấu hiệu rủi ro trong Ontology."""
        indicators: list[str] = []
        is_ip = features.get("IsDomainIP", 0) == 1

        if is_ip:
            indicators.append("DirectIPUsageIndicator")
        if features.get("HasObfuscation", 0) == 1:
            indicators.append("ObfuscationIndicator")
        if features.get("IsHTTPS", 0) == 0:
            indicators.append("InsecureProtocolIndicator")
        if features.get("URLLength", 0) > 54:
            indicators.append("AbnormalLengthIndicator")
        if features.get("NoOfOtherSpecialCharsInURL", 0) > 8:
            indicators.append("HighSpecialCharIndicator")
        if features.get("NoOfDegitsInURL", 0) > 5:
            indicators.append("HighDigitDensityIndicator")
        if features.get("URLSimilarityIndex", 100.0) < 55.0:
            indicators.append("LowSimilarityIndicator")
        if not is_ip and features.get("TLDLegitimateProb", 1.0) < 0.0005:
            indicators.append("SuspiciousTLDIndicator")

        return indicators

    @staticmethod
    def _apply_prep(df: pd.DataFrame, prep_mode: str | None, count_cols: list[str]) -> pd.DataFrame:  # [MỚI]
        out = df.apply(pd.to_numeric, errors="coerce").fillna(0.0)
        if prep_mode == "log1p_counts_v1":
            for col in count_cols:
                if col in out.columns:
                    out[col] = np.log1p(np.clip(out[col].astype(float), 0.0, None))
        return out

    def _build_input(
        self,
        features: dict[str, float],
        feature_names: list[str] | None,
        medians: dict[str, Any] | None = None,
        prep_mode: str | None = None,          # [MỚI]
        count_cols: list[str] | None = None,   # [MỚI]
    ) -> pd.DataFrame:
        cols = feature_names or list(STATIC_FEATURE_KEYS)
        med = medians or self.rf_medians or self.lr_medians or {}
        row = {
            k: float(features[k]) if (k in features and features[k] is not None) else float(med.get(k, 0.0))
            for k in cols
        }
        df = pd.DataFrame([row], columns=cols)
        return self._apply_prep(df, prep_mode, count_cols or DEFAULT_COUNT_COLS)  # [SỬA]

    def _predict_single(self, model: Any, x: pd.DataFrame | np.ndarray) -> float:
        if hasattr(model, "predict_proba"):
            probs = model.predict_proba(x)[0]
            classes = getattr(model, "classes_", None)
            if classes is not None and self.phishing_class_index in classes:
                idx = int(list(classes).index(self.phishing_class_index))
            else:
                idx = self.phishing_class_index
            return float(probs[idx])

        pred = float(model.predict(x)[0])
        return 1.0 - pred if self.phishing_class_index == 0 else pred

    def _predict_ensemble(
        self, features: dict[str, float], indicators: list[str]
    ) -> tuple[float, float | None, float | None]:
        rf_prob: float | None = None
        lr_prob: float | None = None

        if self.rf_model is not None:
            x_rf = self._build_input(
                features,
                self.rf_features,
                self.rf_medians,
                prep_mode=self.rf_prep_mode,        # [SỬA]
                count_cols=self.rf_count_cols,      # [SỬA]
            )
            rf_prob = self._predict_single(self.rf_model, x_rf)

        if self.lr_model is not None:
            x_lr_df = self._build_input(
                features,
                self.lr_features or self.rf_features,
                self.lr_medians,
                prep_mode=self.lr_prep_mode,        # [SỬA]
                count_cols=self.lr_count_cols,      # [SỬA]
            )
            medians = self.lr_medians or self.rf_medians or {}

            if self.lr_scaler is not None:
                scaler_cols = getattr(self.lr_scaler, "feature_names_in_", None)
                if scaler_cols is not None:
                    cols_list = list(scaler_cols)
                    x_lr_df = x_lr_df.reindex(columns=cols_list)
                    for col in cols_list:
                        fill_val = float(medians.get(col, 0.0))
                        x_lr_df[col] = pd.to_numeric(x_lr_df[col], errors="coerce").fillna(fill_val)
                else:
                    x_lr_df = x_lr_df.apply(pd.to_numeric, errors="coerce").fillna(0.0)

                x_lr = np.clip(self.lr_scaler.transform(x_lr_df), -5.0, 5.0)
            else:
                x_lr = x_lr_df.to_numpy(dtype=float)

            lr_prob = self._predict_single(self.lr_model, x_lr)

        if rf_prob is not None and lr_prob is not None and self.include_lr_in_ensemble:
            final_prob = self.rf_weight * rf_prob + (1.0 - self.rf_weight) * lr_prob
            return final_prob, rf_prob, lr_prob
        if rf_prob is not None:
            return rf_prob, rf_prob, lr_prob
        if lr_prob is not None:
            return lr_prob, rf_prob, lr_prob

        score = 0.12 + sum(INDICATOR_WEIGHTS.get(i, 2) * 0.08 for i in indicators)
        return max(0.01, min(0.99, score)), None, None

    @staticmethod
    def _resolve_risk_level_4(verdict: str, ml_prob: float, indicators: list[str]) -> str:
        max_weight = max((INDICATOR_WEIGHTS.get(i, 0) for i in indicators), default=0)

        if verdict == "phishing":
            if ml_prob >= 0.85 or max_weight >= 9:
                return "Critical"
            return "High"

        if sum(INDICATOR_WEIGHTS.get(i, 0) for i in indicators) >= 6:
            return "Medium"
        return "Low"

    def predict(self, raw_url: str) -> DetectionResult:
        extracted = extract_static_features(raw_url, tld_lookup=self.tld_lookup)
        features = {k: float(v) for k, v in extracted["features"].items()}
        domain = extracted["domain"]

        is_ip = features["IsDomainIP"] == 1.0
        sub_domains = int(features["NoOfSubDomain"])

        indicators = self.detect_indicators(features)
        ml_prob, rf_prob, lr_prob = self._predict_ensemble(features, indicators)

        verdict = "phishing" if ml_prob >= self.threshold else "safe"
        risk_level_detail = self._resolve_risk_level_4(verdict, ml_prob, indicators)
        risk_level_db = map_risk_level_to_db(risk_level_detail)

        return DetectionResult(
            url=extracted["url"],
            domain_name=domain,
            is_domain_ip=is_ip,
            sub_domain_count=sub_domains,
            ml_prob=ml_prob,
            rf_prob=rf_prob,
            lr_prob=lr_prob,
            threshold=self.threshold,
            model_version=self.model_version,
            verdict=verdict,
            risk_level_detail=risk_level_detail,
            risk_level=risk_level_db,
            features=features,
            triggered_indicators=indicators,
        )

PHISH = Namespace("http://datn/phishing-ontology#")


class OntologyExplainer:
    def __init__(self, ontology_path: str | Path | None = None) -> None:
        ttl_path = Path(ontology_path) if ontology_path else (PROJECT_ROOT / "ontology" / "phishing_ontology.ttl")
        self.graph = Graph()
        self.indicators_meta: dict[str, dict[str, Any]] = {}
        self.recommendations_meta: dict[str, str] = {}

        if ttl_path.exists():
            self.graph.parse(str(ttl_path), format="turtle")
            self._load_static_catalog()

    def _load_static_catalog(self) -> None:
        q_ind = """
        PREFIX phish: <http://datn/phishing-ontology#>
        SELECT ?ind ?score ?text WHERE {
            ?ind a phish:RiskIndicator ;
                 phish:severityScore ?score ;
                 phish:explanationText ?text .
        }
        """
        for row in self.graph.query(q_ind):
            ind_name = str(row.ind).split("#")[-1]
            self.indicators_meta[ind_name] = {
                "indicator": ind_name,
                "severity_score": int(row.score),
                "reason": str(row.text),
            }

        q_rec = """
        PREFIX phish: <http://datn/phishing-ontology#>
        SELECT ?rec ?text WHERE {
            ?rec a phish:Recommendation ;
                 phish:recommendationText ?text .
        }
        """
        for row in self.graph.query(q_rec):
            rec_name = str(row.rec).split("#")[-1]
            self.recommendations_meta[rec_name] = str(row.text)

    def explain(self, result: DetectionResult) -> dict[str, Any]:
        evidence_list = [
            self.indicators_meta[ind]
            for ind in result.triggered_indicators
            if ind in self.indicators_meta
        ]
        evidence_list.sort(key=lambda x: x["severity_score"], reverse=True)

        reasons = [item["reason"] for item in evidence_list]
        if not reasons:
            reasons = ["Không phát hiện dấu hiệu bất thường về cấu trúc URL từ tập luật Ontology."]

        if result.risk_level_detail in ("Critical", "High"):
            rec_id = "Rec_BlockAndVerify"
        elif result.risk_level_detail == "Medium":
            rec_id = "Rec_CheckDomain"
        else:
            rec_id = "Rec_SafeNote"

        recommendation_text = self.recommendations_meta.get(
            rec_id,
            "Kiểm tra kỹ tên miền trước khi thao tác.",
        )

        return {
            "decision_source": "ml_ontology_hybrid",
            "model_version": result.model_version,
            "rf_prob": round(result.rf_prob, 6) if result.rf_prob is not None else None,
            "lr_prob": round(result.lr_prob, 6) if result.lr_prob is not None else None,
            "risk_level_detail": result.risk_level_detail,
            "recommendation_id": rec_id,
            "recommendation": recommendation_text,
            "reasons": reasons,
            "evidence": evidence_list,
            "raw_url": result.url,
        }
