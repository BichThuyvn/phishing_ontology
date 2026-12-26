import argparse
from collections import Counter
from pathlib import Path
from time import perf_counter
from rdflib import Graph, RDF, URIRef

try:
    from pyshacl import validate
except ImportError:
    validate = None

ROOT = Path(__file__).resolve().parents[1]
QUERIES_DIR = ROOT / "queries"
ONTOLOGY_PATH = ROOT / "ontology" / "phishing_ontology.ttl"
SAMPLE_PATH = ROOT / "data" / "ontology" / "sample_sparql.ttl"
INVALID_SAMPLE_PATH = ROOT / "data" / "ontology" / "invalid_sample.ttl"
SHACL_PATH = ROOT / "ontology" / "phishing_shacl.ttl"
PHISH = "http://datn/phishing-ontology#"


def load_graphs() -> tuple[Graph, Graph, Graph]:
    g_ont = Graph().parse(ONTOLOGY_PATH, format="turtle")
    g_sample = Graph().parse(SAMPLE_PATH, format="turtle")
    g_all = g_ont | g_sample
    return g_ont, g_sample, g_all


def short_val(val) -> str:
    if val is None:
        return "-"
    text = str(val)
    if isinstance(val, URIRef):
        return text.rsplit("#", 1)[-1] if "#" in text else text.rsplit("/", 1)[-1]
    return text


def summarize_results(results_graph: Graph) -> list[tuple[str, str, int]]:
    SH = "http://www.w3.org/ns/shacl#"
    focus_query = """
        PREFIX sh: <http://www.w3.org/ns/shacl#>
        SELECT ?focus ?msg WHERE {
            ?r a sh:ValidationResult ;
               sh:focusNode ?focus .
            OPTIONAL { ?r sh:resultMessage ?msg . }
        }
    """
    counts = Counter()
    for row in results_graph.query(focus_query):
        focus = short_val(row[0])
        msg = str(row[1]) if row[1] is not None else ""
        counts[(focus, msg)] += 1
    return sorted(
        ((focus, msg, cnt) for (focus, msg), cnt in counts.items()),
        key=lambda item: (-item[2], item[0]),
    )


def run_query_file(g: Graph, query_path: Path) -> None:
    t0 = perf_counter()
    result = g.query(query_path.read_text(encoding="utf-8"))
    headers = [str(v) for v in (result.vars or [])]
    rows = [[short_val(col) for col in row] for row in result]
    elapsed_ms = (perf_counter() - t0) * 1000

    print(f"\n[{query_path.name}] {len(rows)} dòng ({elapsed_ms:.2f} ms)")
    if not rows:
        print("  (trống)")
        return

    widths = [
        max(len(headers[i]) if i < len(headers) else 0, *(len(r[i]) for r in rows))
        for i in range(len(rows[0]))
    ]
    if headers:
        print("  " + " | ".join(h.ljust(widths[i]) for i, h in enumerate(headers)))
        print("  " + "-+-".join("-" * w for w in widths))

    for r in rows:
        print("  " + " | ".join(val.ljust(widths[i]) for i, val in enumerate(r)))


def run_shacl_check(
    title: str,
    data_graph: Graph,
    shacl_graph: Graph,
    inference: str,
    show_full_report: bool,
    expect_conforms: bool | None = None,
) -> None:
    print(f"\n[{title}] (inference={inference})")
    if validate is None:
        print("  (Bỏ qua: chưa cài pyshacl)")
        return
    if not SHACL_PATH.exists():
        print(f"  (Bỏ qua: không tìm thấy {SHACL_PATH})")
        return

    conforms, results_graph, report_text = validate(
        data_graph,
        shacl_graph=shacl_graph,
        inference=inference,
    )
    status = "OK" if expect_conforms is None or conforms == expect_conforms else "MISMATCH"
    print(f"  Conforms: {conforms} [{status}]")

    if not conforms:
        summary = summarize_results(results_graph)
        if summary:
            print("  Tổng hợp vi phạm theo focusNode:")
            for focus, msg, cnt in summary:
                suffix = f" - {msg}" if msg else ""
                print(f"    - {focus} (x{cnt}){suffix}")
        if show_full_report:
            print(report_text)


def print_counts(g_ont: Graph, g_sample: Graph, g_all: Graph) -> None:
    phish = lambda name: URIRef(f"{PHISH}{name}")
    url_cnt = sum(1 for _ in g_all.triples((None, RDF.type, phish("URL"))))
    assess_cnt = sum(1 for _ in g_all.triples((None, RDF.type, phish("RiskAssessment"))))
    ind_cnt = sum(1 for _ in g_all.triples((None, phish("exhibitsIndicator"), None)))
    feat_cnt = sum(1 for _ in g_all.triples((None, phish("hasFeature"), None)))

    print(
        f"\nTriples: TBox={len(g_ont)} | ABox={len(g_sample)} | Tổng={len(g_all)}\n"
        f"Thống kê: URL={url_cnt} | Assessment={assess_cnt} | "
        f"exhibitsIndicator={ind_cnt} | hasFeature={feat_cnt}"
    )


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Chạy kiểm thử SHACL và SPARQL.")
    parser.add_argument(
        "--inference",
        choices=("none", "rdfs", "owlrl", "both"),
        default="none",
        help="Chế độ suy diễn SHACL (mặc định: none để tránh lẫn TBox seed).",
    )
    parser.add_argument(
        "--full-report",
        action="store_true",
        help="In toàn bộ SHACL Validation Report chi tiết.",
    )
    return parser.parse_args()


def main() -> None:
    args = parse_args()
    g_ont, g_sample, g_all = load_graphs()
    print_counts(g_ont, g_sample, g_all)

    shacl_graph = Graph().parse(SHACL_PATH, format="turtle") if SHACL_PATH.exists() else Graph()

    # 1. Kiểm thử dương tính trên mẫu ABox (và đối chiếu đồ thị hợp nhất)
    run_shacl_check(
        "SHACL Positive (ABox sample)",
        g_sample,
        shacl_graph,
        inference=args.inference,
        show_full_report=args.full_report,
        expect_conforms=True,
    )

    # 2. Kiểm thử âm tính trên dữ liệu lỗi
    if INVALID_SAMPLE_PATH.exists():
        g_invalid = Graph().parse(INVALID_SAMPLE_PATH, format="turtle")
        run_shacl_check(
            "SHACL Negative (invalid_sample)",
            g_invalid,
            shacl_graph,
            inference=args.inference,
            show_full_report=args.full_report,
            expect_conforms=False,
        )
    else:
        print(f"\n[SHACL Negative] (Bỏ qua: không tìm thấy {INVALID_SAMPLE_PATH})")

    # 3. Chạy bộ truy vấn SPARQL trên đồ thị hợp nhất
    for query_path in sorted(QUERIES_DIR.glob("q*.rq")):
        run_query_file(g_all, query_path)


if __name__ == "__main__":
    main()