from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
import re
from typing import Any

from rdflib import Graph, Literal, Namespace, RDF, RDFS, URIRef, XSD

try:
    from pyshacl import validate as shacl_validate
except ImportError:
    shacl_validate = None

PROJECT_ROOT = Path(__file__).resolve().parents[2]
PHISH = Namespace("http://datn/phishing-ontology#")


def _slug_id(prefix: str, value: str) -> URIRef:
    clean = re.sub(r"[^A-Za-z0-9_]", "_", value).strip("_") or "item"
    return PHISH[f"{prefix}_{clean[:40]}"]


class KnowledgeGraphService:
    VALID_VERDICTS = {"phishing", "safe", "suspicious"}
    VALID_RISK_LEVELS = {"Low", "Medium", "High", "Critical"}

    def __init__(
        self,
        ontology_path: Path | None = None,
        shacl_path: Path | None = None,
        queries_dir: Path | None = None,
    ) -> None:
        self.ontology_path = ontology_path or (PROJECT_ROOT / "ontology" / "phishing_ontology.ttl")
        self.shacl_path = shacl_path or (PROJECT_ROOT / "ontology" / "phishing_shacl.ttl")
        self.queries_dir = queries_dir or (PROJECT_ROOT / "queries")

        self.tbox_graph = Graph()
        self.shacl_graph = Graph()
        self.queries: dict[str, str] = {}
        self.loaded = False

        self.reload()

    def reload(self) -> None:
        g_ont = Graph()
        if self.ontology_path.exists():
            g_ont.parse(str(self.ontology_path), format="turtle")
        self.tbox_graph = g_ont

        g_shacl = Graph()
        if self.shacl_path.exists():
            g_shacl.parse(str(self.shacl_path), format="turtle")
        self.shacl_graph = g_shacl

        loaded_queries: dict[str, str] = {}
        if self.queries_dir.exists():
            for q_path in sorted(self.queries_dir.glob("q*.rq")):
                loaded_queries[q_path.stem] = q_path.read_text(encoding="utf-8")
        self.queries = loaded_queries
        self.loaded = self.ontology_path.exists() and self.shacl_path.exists()

    def _get_tbox_indicator_meta(self) -> dict[str, dict[str, Any]]:
        q = """
            PREFIX phish: <http://datn/phishing-ontology#>
            PREFIX rdfs:  <http://www.w3.org/2000/01/rdf-schema#>
            SELECT ?ind ?score ?text ?label WHERE {
                ?ind a phish:RiskIndicator .
                OPTIONAL { ?ind phish:severityScore ?score . }
                OPTIONAL { ?ind phish:explanationText ?text . }
                OPTIONAL { ?ind rdfs:label ?label . }
            }
        """
        meta: dict[str, dict[str, Any]] = {}
        for row in self.tbox_graph.query(q):
            name = str(row.ind).rsplit("#", 1)[-1]
            cur = meta.setdefault(
                name,
                {"severity_score": None, "explanation": None, "label": None},
            )
            if row.score is not None and cur["severity_score"] is None:
                cur["severity_score"] = int(row.score)
            if row.text is not None and cur["explanation"] is None:
                cur["explanation"] = str(row.text)
            if row.label is not None and cur["label"] is None:
                cur["label"] = str(row.label)
        return meta

    def build_scan_abox(
        self,
        raw_url: str,
        domain: str,
        verdict: str,
        risk_level_detail: str,
        ml_prob: float,
        model_version: str,
        indicators: list[str],
        recommendation_id: str,
        recommendation_text: str,
        features: dict[str, float] | None = None,
        assessed_at: datetime | None = None,
    ) -> Graph:
        g = Graph()
        g.bind("phish", PHISH)
        g.bind("rdfs", RDFS)

        ts = assessed_at or datetime.now(timezone.utc)
        url_node = _slug_id("URL", domain or raw_url)
        assess_node = _slug_id("Assess", f"{domain}_{int(ts.timestamp())}")
        model_node = _slug_id("Model", model_version)
        rec_node = PHISH[recommendation_id] if recommendation_id else _slug_id("Rec", "Default")

        safe_verdict = verdict if verdict in self.VALID_VERDICTS else "suspicious"
        norm_risk = (risk_level_detail or "Low").strip().capitalize()
        safe_risk = norm_risk if norm_risk in self.VALID_RISK_LEVELS else "Low"
        safe_prob = max(0.0, min(1.0, float(ml_prob)))

        g.add((model_node, RDF.type, PHISH.ModelVersion))
        g.add((model_node, RDFS.label, Literal(model_version, lang="vi")))

        g.add((rec_node, RDF.type, PHISH.Recommendation))
        g.add((rec_node, RDFS.label, Literal(recommendation_text, lang="vi")))
        g.add((rec_node, PHISH.recommendationText, Literal(recommendation_text, lang="vi")))

        g.add((assess_node, RDF.type, PHISH.RiskAssessment))
        g.add((assess_node, PHISH.assessedAt, Literal(ts.isoformat(), datatype=XSD.dateTime)))
        g.add((assess_node, PHISH.producedBy, model_node))
        g.add((assess_node, PHISH.verdictLabel, Literal(safe_verdict)))
        g.add((assess_node, PHISH.mlPhishingProb, Literal(safe_prob, datatype=XSD.float)))
        g.add((assess_node, PHISH.riskLevelLabel, Literal(safe_risk)))
        g.add((assess_node, PHISH.hasRecommendation, rec_node))

        g.add((url_node, RDF.type, PHISH.URL))
        g.add((url_node, PHISH.urlString, Literal(raw_url, datatype=XSD.string)))
        g.add((url_node, PHISH.hasAssessment, assess_node))

        # Không ghi đè severityScore/rdfs:label lên TBox indicator
        for ind_name in indicators:
            ind_node = PHISH[ind_name]
            g.add((ind_node, RDF.type, PHISH.RiskIndicator))
            g.add((url_node, PHISH.exhibitsIndicator, ind_node))
            g.add((assess_node, PHISH.supportedBy, ind_node))

        if features:
            for feat_key, feat_val in list(features.items())[:8]:
                feat_node = _slug_id("Feat", f"{domain}_{feat_key}")
                g.add((feat_node, RDF.type, PHISH.URLFeature))
                g.add((feat_node, PHISH.featureName, Literal(feat_key, datatype=XSD.string)))
                g.add((feat_node, PHISH.featureValue, Literal(float(feat_val), datatype=XSD.float)))
                g.add((url_node, PHISH.hasFeature, feat_node))

        return g
    
    def validate_abox(self, abox_graph: Graph) -> dict[str, Any]:
        if shacl_validate is None:
            return {"conforms": None, "status": "skipped_no_pyshacl", "violations": []}
        if len(self.shacl_graph) == 0:
            return {"conforms": None, "status": "skipped_no_shacl_file", "violations": []}

        # Gộp metadata indicator/recommendation từ TBox vào bản sao để validate, tránh báo thiếu oan
        data_graph = Graph()
        data_graph += abox_graph
        for ind_node in abox_graph.subjects(RDF.type, PHISH.RiskIndicator):
            for p in (RDFS.label, PHISH.severityScore, PHISH.explanationText):
                for o in self.tbox_graph.objects(ind_node, p):
                    data_graph.add((ind_node, p, o))

        conforms, results_graph, _ = shacl_validate(
            data_graph,
            shacl_graph=self.shacl_graph,
            inference="none",
        )
        violations: list[dict[str, Any]] = []
        if not conforms:
            q = """
                PREFIX sh: <http://www.w3.org/ns/shacl#>
                SELECT ?focus ?msg ?val ?comp WHERE {
                    ?r a sh:ValidationResult ;
                       sh:focusNode ?focus .
                    OPTIONAL { ?r sh:resultMessage ?msg . }
                    OPTIONAL { ?r sh:value ?val . }
                    OPTIONAL { ?r sh:sourceConstraintComponent ?comp . }
                }
            """
            for row in results_graph.query(q):
                focus = str(row[0]).rsplit("#", 1)[-1]
                msg = str(row[1]) if row[1] is not None else ""
                item: dict[str, Any] = {"focus": focus, "message": msg}
                if row[2] is not None:
                    item["value"] = str(row[2])
                if row[3] is not None:
                    item["component"] = str(row[3]).rsplit("#", 1)[-1]
                violations.append(item)

        return {
            "conforms": bool(conforms),
            "status": "valid" if conforms else "violation",
            "violations_count": len(violations),
            "violations": violations,
        }

    def query_graph(
        self,
        abox_graph: Graph | None = None,
        query_name: str = "q5_top_indicators",
    ) -> list[dict[str, Any]]:
        sparql = self.queries.get(query_name)
        if not sparql:
            return []
        target = self.tbox_graph if abox_graph is None else (self.tbox_graph | abox_graph)
        rows: list[dict[str, Any]] = []
        result = target.query(sparql)
        cols = [str(v) for v in (result.vars or [])]
        for row in result:
            item: dict[str, Any] = {}
            for idx, col in enumerate(cols):
                val = row[idx]
                item[col] = (
                    str(val).rsplit("#", 1)[-1]
                    if isinstance(val, URIRef)
                    else (str(val) if val is not None else None)
                )
            rows.append(item)
        return rows

    def _get_tbox_recommendation_meta(self) -> dict[str, str]:
        q = """
            PREFIX phish: <http://datn/phishing-ontology#>
            SELECT ?rec ?text WHERE {
                ?rec a phish:Recommendation .
                OPTIONAL { ?rec phish:recommendationText ?text . }
            }
        """
        rec_meta: dict[str, str] = {}
        for row in self.tbox_graph.query(q):
            name = str(row.rec).rsplit("#", 1)[-1]
            if row.text is not None and name not in rec_meta:
                rec_meta[name] = str(row.text)
        return rec_meta

    def build_explanation_from_sparql(
        self,
        abox_graph: Graph,
        raw_url: str,
        model_version: str,
        risk_level_detail: str,
        rf_prob: float | None,
        lr_prob: float | None,
        fallback_explanation: dict[str, Any],
    ) -> dict[str, Any]:
        q1_rows = self.query_graph(abox_graph, "q1_url_indicators")
        q3_rows = self.query_graph(abox_graph, "q3_recommendations")
        tbox_meta = self._get_tbox_indicator_meta()
        tbox_rec_meta = self._get_tbox_recommendation_meta()

        fallback_by_ind = {
            item.get("indicator"): item
            for item in (fallback_explanation.get("evidence") or [])
            if isinstance(item, dict) and item.get("indicator")
        }

        evidence_list: list[dict[str, Any]] = []
        seen_indicators: set[str] = set()
        for row in q1_rows:
            ind_name = (row.get("indicator") or "").strip()
            if not ind_name or ind_name in seen_indicators:
                continue
            seen_indicators.add(ind_name)

            meta = tbox_meta.get(ind_name, {})
            fb = fallback_by_ind.get(ind_name, {})

            severity = meta.get("severity_score")
            if severity is None:
                try:
                    severity = int(float(row.get("severity") or fb.get("severity_score") or 0))
                except (TypeError, ValueError):
                    severity = 0

            reason = (
                meta.get("explanation")
                or fb.get("reason")
                or row.get("indicatorLabel")
                or ind_name
            )
            label = meta.get("label") or fb.get("label") or ind_name

            evidence_list.append(
                {
                    "indicator": ind_name,
                    "label": label,
                    "severity_score": severity,
                    "reason": reason,
                }
            )
        evidence_list.sort(key=lambda x: x["severity_score"], reverse=True)

        reasons = [item["reason"] for item in evidence_list]
        if not reasons:
            reasons = ["Không phát hiện dấu hiệu bất thường trên đồ thị tri thức cho URL này."]

        rec_id = fallback_explanation.get("recommendation_id") or "Rec_SafeNote"
        rec_text = (
            tbox_rec_meta.get(rec_id)
            or fallback_explanation.get("recommendation")
            or ""
        )

        matched_q3 = next(
            (
                r
                for r in q3_rows
                if str(r.get("recommendation") or "") == rec_id and r.get("recText")
            ),
            None,
        )
        if matched_q3:
            rec_text = tbox_rec_meta.get(rec_id) or str(matched_q3["recText"])
        else:
            for row in q3_rows:
                cand_id = str(row.get("recommendation") or "")
                cand_text = str(row.get("recText") or "").strip()
                if cand_text:
                    rec_id = cand_id or rec_id
                    rec_text = tbox_rec_meta.get(rec_id) or cand_text
                    break

        return {
            "decision_source": "sparql_kg_shacl",
            "model_version": model_version,
            "rf_prob": round(float(rf_prob), 6) if rf_prob is not None else None,
            "lr_prob": round(float(lr_prob), 6) if lr_prob is not None else None,
            "risk_level_detail": risk_level_detail,
            "recommendation_id": rec_id,
            "recommendation": rec_text,
            "reasons": reasons,
            "evidence": evidence_list,
            "raw_url": raw_url,
            "sparql_summary": {
                "q1_raw_rows_count": len(q1_rows),
                "evidence_count": len(evidence_list),
                "q3_recommendations_count": len(q3_rows),
            },
        }