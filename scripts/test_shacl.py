from pathlib import Path
from rdflib import Graph, Literal, Namespace, RDF, XSD
from rdflib.namespace import SH
from pyshacl import validate

PHISH = Namespace("http://datn/phishing-ontology#")
ROOT = Path(__file__).resolve().parents[1]

shacl_graph = Graph()
shacl_graph.parse(ROOT / "ontology" / "phishing_shapes.ttl", format="turtle")


def run_case(name: str, add_instances_fn):
    g = Graph()
    g.parse(ROOT / "ontology" / "phishing_ontology.ttl", format="turtle")
    add_instances_fn(g)

    conforms, results_graph, _ = validate(
        g,
        shacl_graph=shacl_graph,
        inference="rdfs",
        abort_on_first=False,
    )
    assessments = list(g.subjects(RDF.type, PHISH.RiskAssessment))
    results = list(results_graph.subjects(RDF.type, SH.ValidationResult))

    print(f"\n[{name}] RiskAssessment={len(assessments)} | conforms={conforms} | violations={len(results)}")
    for r in results:
        focus = str(results_graph.value(r, SH.focusNode) or "").split("#")[-1]
        raw_path = results_graph.value(r, SH.resultPath)
        inv_prop = results_graph.value(raw_path, SH.inversePath) if raw_path else None
        if inv_prop:
            path = f"inv({str(inv_prop).split('#')[-1]})"
        else:
            path = str(raw_path or "").split("#")[-1]
        msg = str(results_graph.value(r, SH.resultMessage) or "")
        print(f"  - {focus} | {path}: {msg}")


def valid_data(g: Graph):
    u = PHISH["URL_Valid_01"]
    a = PHISH["Assessment_Valid_01"]
    g.add((u, RDF.type, PHISH.URL))
    g.add((u, PHISH.urlString, Literal("https://example.edu.vn", datatype=XSD.string)))
    g.add((u, PHISH.hasAssessment, a))

    g.add((a, RDF.type, PHISH.RiskAssessment))
    g.add((a, PHISH.assessedAt, Literal("2026-12-23T09:00:00+07:00", datatype=XSD.dateTime)))
    g.add((a, PHISH.producedBy, PHISH.Model_Base_v1))
    g.add((a, PHISH.verdictLabel, Literal("safe")))
    g.add((a, PHISH.mlPhishingProb, Literal(0.12, datatype=XSD.float)))


def invalid_data(g: Graph):
    u = PHISH["URL_Invalid_01"]
    a = PHISH["Assessment_Invalid_01"]
    g.add((u, RDF.type, PHISH.URL))
    g.add((u, PHISH.urlString, Literal("http://192.168.1.55/login", datatype=XSD.string)))
    # Thiếu hasAssessment, thiếu assessedAt, mlPhishingProb ngoài [0, 1]

    g.add((a, RDF.type, PHISH.RiskAssessment))
    g.add((a, PHISH.producedBy, PHISH.Model_Base_v1))
    g.add((a, PHISH.verdictLabel, Literal("phishing")))
    g.add((a, PHISH.mlPhishingProb, Literal(1.5, datatype=XSD.float)))


run_case("VALID", valid_data)
run_case("INVALID", invalid_data)