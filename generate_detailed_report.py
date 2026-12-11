"""
Comprehensive Technical Report PDF Generator — AI Cyber Attack Prediction Engine
==================================================================================

Generates a detailed, publication-quality technical report documenting:
  1. Executive Summary & Triple-Domain Architecture
  2. End-to-End 11-Tier Architecture & Module Map
  3. Real-Time Hardware Discovery (SendARP), Monotonic WebSockets, Mobile Auto-ID & LAN Overlay
  4. Benchmark ML & Graph Intelligence Model Zoo (CICIDS2017 / CSE-CIC-IDS2018)
  5. Next-Target Forecasting Research (campaigns_v1, forecaster_v1, Ablations & Streaming Detector)
  6. Dynamic Multi-Factor Risk, Explainable AI (Tree SHAP / Fallback) & MITRE ATT&CK Playbooks
  7. Interactive Dark SOC Dashboard & Live 3-Device Simulation Lab (Embedded Figures & Screenshots)
  8. Comprehensive REST, Simulation Lab (/sim/*), Companion & WebSocket API Reference
  9. Single-Click Launcher, Performance Soaks, Hardening & Automated Verification Summary
 10. Safety Guardrails, Honest Limitations & Academic Conclusion
"""

from pathlib import Path
from reportlab.lib.pagesizes import letter
from reportlab.lib import colors
from reportlab.lib.utils import ImageReader
from reportlab.platypus import (
    SimpleDocTemplate,
    Paragraph,
    Spacer,
    Table,
    TableStyle,
    PageBreak,
    KeepTogether,
    HRFlowable,
    Image,
)
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.enums import TA_CENTER, TA_LEFT, TA_JUSTIFY
from reportlab.pdfgen import canvas

PROJECT_ROOT = Path(__file__).resolve().parent
PDF_OUTPUT_PATH = PROJECT_ROOT / "AI_Cyber_Attack_Prediction_Engine_Detailed_Report.pdf"
IMAGES_DIR = PROJECT_ROOT / "docs" / "images"
RESEARCH_FIG_DIR = PROJECT_ROOT / "research" / "outputs" / "figures"
SCREENSHOTS_DIR = PROJECT_ROOT / "tests" / "screenshots"


def fit_image(path: Path, max_w: float, max_h: float) -> Image | None:
    """Load image preserving exact aspect ratio within (max_w, max_h)."""
    if not path.exists():
        return None
    iw, ih = ImageReader(str(path)).getSize()
    if iw <= 0 or ih <= 0:
        return None
    scale = min(max_w / float(iw), max_h / float(ih))
    return Image(str(path), width=float(iw) * scale, height=float(ih) * scale)


class NumberedCanvas(canvas.Canvas):
    """Two-pass canvas adding running headers and dynamic page counts."""

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self._saved_page_states = []

    def showPage(self):
        self._saved_page_states.append(dict(self.__dict__))
        self._startPage()

    def save(self):
        num_pages = len(self._saved_page_states)
        for state in self._saved_page_states:
            self.__dict__.update(state)
            self.draw_page_decorations(num_pages)
            super().showPage()
        super().save()

    def draw_page_decorations(self, page_count):
        if self._pageNumber == 1:
            return
        self.saveState()
        self.setFont("Helvetica", 8)
        self.setFillColor(colors.HexColor("#64748b"))
        self.drawString(45, 754, "CyberShield AI — AI Cyber Attack Prediction Engine | Comprehensive Technical Report")
        self.setStrokeColor(colors.HexColor("#cbd5e1"))
        self.setLineWidth(0.5)
        self.line(45, 748, 567, 748)
        self.line(45, 44, 567, 44)
        self.drawString(45, 31, "Engineering Design & Defensive Cybersecurity Research | Vishwakarma Institute of Technology (VIT Pune)")
        self.drawRightString(567, 31, f"Page {self._pageNumber} of {page_count}")
        self.restoreState()


def _styled_table(data, col_widths, highlight_rows=None, align_center_from_col=None):
    t = Table(data, colWidths=col_widths, repeatRows=1)
    cmds = [
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#ede9fe")),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#cbd5e1")),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("TOPPADDING", (0, 0), (-1, -1), 2.8),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 2.8),
        ("LEFTPADDING", (0, 0), (-1, -1), 4),
        ("RIGHTPADDING", (0, 0), (-1, -1), 4),
    ]
    if align_center_from_col is not None:
        cmds.append(("ALIGN", (align_center_from_col, 0), (-1, -1), "CENTER"))
    for row_idx, bg_hex in (highlight_rows or []):
        cmds.append(("BACKGROUND", (0, row_idx), (-1, row_idx), colors.HexColor(bg_hex)))
    t.setStyle(TableStyle(cmds))
    return t


def build_pdf():
    doc = SimpleDocTemplate(
        str(PDF_OUTPUT_PATH),
        pagesize=letter,
        leftMargin=45,
        rightMargin=45,
        topMargin=50,
        bottomMargin=48,
    )

    styles = getSampleStyleSheet()
    ACCENT_RED = colors.HexColor("#dc2626")
    ACCENT_PURPLE = colors.HexColor("#6d28d9")
    TEXT_DARK = colors.HexColor("#1e293b")
    TEXT_MUTED = colors.HexColor("#475569")

    title_style = ParagraphStyle(
        "DocTitle",
        parent=styles["Normal"],
        fontName="Helvetica-Bold",
        fontSize=21,
        leading=25,
        textColor=ACCENT_RED,
        spaceAfter=3,
    )
    subtitle_style = ParagraphStyle(
        "DocSubtitle",
        parent=styles["Normal"],
        fontName="Helvetica-Bold",
        fontSize=11.5,
        leading=15,
        textColor=ACCENT_PURPLE,
        spaceAfter=8,
    )
    meta_style = ParagraphStyle(
        "DocMeta",
        parent=styles["Normal"],
        fontName="Helvetica",
        fontSize=8.2,
        leading=11.5,
        textColor=TEXT_MUTED,
    )
    tbl_hdr_style = ParagraphStyle(
        "TblHdr",
        parent=styles["Normal"],
        fontName="Helvetica-Bold",
        fontSize=8,
        leading=10,
        textColor=colors.HexColor("#1e1b4b"),
    )
    tbl_cell_style = ParagraphStyle(
        "TblCell",
        parent=styles["Normal"],
        fontName="Helvetica",
        fontSize=8,
        leading=10.5,
        textColor=TEXT_DARK,
    )
    tbl_num_style = ParagraphStyle(
        "TblNum",
        parent=styles["Normal"],
        fontName="Helvetica",
        fontSize=7.8,
        leading=10,
        textColor=TEXT_DARK,
        alignment=TA_CENTER,
    )
    tbl_code_style = ParagraphStyle(
        "TblCode",
        parent=styles["Normal"],
        fontName="Courier",
        fontSize=7.4,
        leading=9.8,
        textColor=colors.HexColor("#0f172a"),
    )
    h1_style = ParagraphStyle(
        "Heading1Custom",
        parent=styles["Normal"],
        fontName="Helvetica-Bold",
        fontSize=13,
        leading=16.5,
        textColor=ACCENT_PURPLE,
        spaceBefore=12,
        spaceAfter=5,
        keepWithNext=True,
    )
    h2_style = ParagraphStyle(
        "Heading2Custom",
        parent=styles["Normal"],
        fontName="Helvetica-Bold",
        fontSize=10.2,
        leading=13.5,
        textColor=ACCENT_RED,
        spaceBefore=8,
        spaceAfter=3,
        keepWithNext=True,
    )
    body_style = ParagraphStyle(
        "BodyCustom",
        parent=styles["Normal"],
        fontName="Helvetica",
        fontSize=9,
        leading=13,
        textColor=TEXT_DARK,
        spaceAfter=5,
        alignment=TA_JUSTIFY,
    )
    code_style = ParagraphStyle(
        "CodeCustom",
        parent=styles["Normal"],
        fontName="Courier",
        fontSize=7.8,
        leading=10.5,
        textColor=colors.HexColor("#0f172a"),
        backColor=colors.HexColor("#f1f5f9"),
        spaceBefore=3,
        spaceAfter=5,
        leftIndent=6,
        rightIndent=6,
        topIndent=4,
        bottomIndent=4,
    )
    callout_style = ParagraphStyle(
        "CalloutCustom",
        parent=body_style,
        fontSize=8.5,
        leading=12,
        textColor=colors.HexColor("#1e293b"),
        backColor=colors.HexColor("#f5f3ff"),
        borderColor=colors.HexColor("#c4b5fd"),
        borderWidth=0.6,
        borderPadding=6,
        spaceBefore=4,
        spaceAfter=7,
    )
    caption_style = ParagraphStyle(
        "CaptionCustom",
        parent=styles["Normal"],
        fontName="Helvetica-Oblique",
        fontSize=8,
        leading=10.5,
        textColor=TEXT_MUTED,
        alignment=TA_CENTER,
        spaceBefore=2,
        spaceAfter=8,
    )

    story = []

    # ══════════════════════════════════════════════════════════════════════════
    # COVER / HEADER BANNER
    # ══════════════════════════════════════════════════════════════════════════
    story.append(Paragraph("CYBERSHIELD AI — AI CYBER ATTACK PREDICTION ENGINE", title_style))
    story.append(
        Paragraph(
            "Technical Architecture, Layer-2 Discovery, Next-Target Forecasting Research & Multi-Device Lab Report",
            subtitle_style,
        )
    )
    story.append(
        Paragraph(
            "<b>Author / Lead Developer:</b> Rahul Gore &nbsp;|&nbsp; "
            "<b>Institution:</b> Vishwakarma Institute of Technology (VIT Pune)<br/>"
            "<b>Runtime Stack:</b> Python 3.10+ (Verified 3.14.3), FastAPI, Uvicorn, XGBoost 3.4, PyTorch Geometric, Tree SHAP, "
            "React 19, Vite 8.2, Cytoscape.js 3.34, ReportLab<br/>"
            "<b>Execution Domains:</b> Physical Wi-Fi / LAN Discovery, 21-Node CICIDS2017/2018 Benchmark &amp; Live 3–5 Device Lab Simulation",
            meta_style,
        )
    )
    story.append(Spacer(1, 5))
    story.append(HRFlowable(width="100%", thickness=1.5, color=ACCENT_RED, spaceAfter=9))

    # ══════════════════════════════════════════════════════════════════════════
    # 1. EXECUTIVE SUMMARY
    # ══════════════════════════════════════════════════════════════════════════
    story.append(Paragraph("1. Executive Summary &amp; Problem Formulation", h1_style))
    story.append(
        Paragraph(
            "Conventional Security Operations Center (SOC) tools—firewalls, signature Intrusion Detection Systems (IDS), and "
            "alert-only SIEM pipelines—operate reactively. They raise isolated per-host alerts after an initial reconnaissance "
            "probe or burst occurs, leaving defenders with flat alert queues rather than topological visibility into which "
            "downstream asset an adversary is most likely to target next.",
            body_style,
        )
    )
    story.append(
        Paragraph(
            "<b>CyberShield AI</b> reframes defensive cyber situational awareness as an integrated <b>graph-based next-target "
            "forecasting, streaming anomaly detection, dynamic risk prioritization, and virtual containment workflow</b>. Across "
            "all eleven engineering stages (S0–S11), the project unifies real hardware LAN monitoring, CICIDS benchmark modeling, "
            "synthetic multi-hop campaign research (<code>data/campaigns_v1</code>, 5,000 campaigns), a zero-leakage calibrated pairwise "
            "ranker (<code>forecaster_v1</code>), explainable AI (<code>TreeExplainer</code> SHAP with transparent rule-based fallback), "
            "and a live 3–5 device interactive demonstrator.",
            body_style,
        )
    )
    story.append(
        Paragraph(
            "<b>Triple-Domain Architecture &amp; Strict Safety Disclosure</b><br/>"
            "• <b>Real Physical Wi-Fi / LAN Mode:</b> Parallel Win32 <code>SendARP</code> Layer-2 discovery audits active routers, "
            "PCs, and ICMP-silent smartphones in ~4 seconds with zero hardcoded IPs, plus live <code>/sim/*</code> alert overlays.<br/>"
            "• <b>21-Node Enterprise Campus Benchmark:</b> Evaluates XGBoost, Isolation Forest, GraphSAGE GNN, and Temporal LSTM "
            "across 15 chronological CICIDS2017 / CSE-CIC-IDS2018 windows.<br/>"
            "• <b>Live 3–5 Device Simulation Lab:</b> Unites the Central Engine (<code>:8000</code>), React SOC Dashboard (<code>:5173</code>), "
            "Monitored Endpoints (<code>target.py :9001</code>), and Synthetic Telemetry Generator (<code>attacker.py :9002</code>) via SSE, "
            "monotonic <code>seq</code> WebSockets, virtual isolation (HTTP 503 enforcement), and causal <code>LiveEvaluator</code> logging.<br/>"
            "• <b>Purely Defensive / Synthetic Simulation Guarantee:</b> No real exploits, raw socket port scans, credential guessing, "
            "or OS firewall mutations exist; telemetry records are rate-capped JSON (&lt;= 2 req/s, &lt;= 10 events/batch).",
            callout_style,
        )
    )

    # ══════════════════════════════════════════════════════════════════════════
    # 2. END-TO-END 11-TIER ARCHITECTURE
    # ══════════════════════════════════════════════════════════════════════════
    story.append(Paragraph("2. End-to-End 11-Tier System Architecture", h1_style))
    arch_rows = [
        [Paragraph("Tier", tbl_hdr_style), Paragraph("Key Modules", tbl_hdr_style), Paragraph("Engineering Function &amp; Output", tbl_hdr_style)],
        [Paragraph("<b>1. Physical Discovery</b>", tbl_cell_style), Paragraph("backend/app/services/scanner.py, lan_service.py", tbl_code_style), Paragraph("128-worker Win32 SendARP sweep (~4 s), OS gateway lookup, BIOS detection, IEEE OUI vendor &amp; hostname inference.", tbl_cell_style)],
        [Paragraph("<b>2. Dataset Benchmarks</b>", tbl_cell_style), Paragraph("ml/dataset/, run_pipeline.py", tbl_code_style), Paragraph("CICIDS2017 &amp; CSE-CIC-IDS2018 ingestion across 15 chronological windows on a 21-node topology.", tbl_cell_style)],
        [Paragraph("<b>3. Campaign Simulator</b>", tbl_cell_style), Paragraph("research/campaign_sim/, data/campaigns_v1/", tbl_code_style), Paragraph("Seeded Schema V2 campaign generator producing 5,000 multi-hop campaigns (17,458 transitions) + Bayes ceiling.", tbl_cell_style)],
        [Paragraph("<b>4. Unified Feature Layer</b>", tbl_cell_style), Paragraph("research/forecast/features.py, feature_schema.yaml", tbl_code_style), Paragraph("Single 22-feature codepath (13 graph/asset + 9 stream behavior features) shared by offline training and live API.", tbl_cell_style)],
        [Paragraph("<b>5. AI &amp; Ranker Models</b>", tbl_cell_style), Paragraph("ml/models/, models/forecaster_v1/", tbl_code_style), Paragraph("XGBoost, Isolation Forest, GraphSAGE GNN, Temporal LSTM, plus exported calibrated XGBRanker forecaster_v1.", tbl_cell_style)],
        [Paragraph("<b>6. Streaming Detector</b>", tbl_cell_style), Paragraph("backend/app/services/sim_bridge.py", tbl_code_style), Paragraph("Sliding-window PORT_SCAN_PATTERN (T1046), HIGH_RATE_BURST (T1499), MULTI_STAGE_SEQUENCE, IF &amp; XGBoost scoring.", tbl_cell_style)],
        [Paragraph("<b>7. Dynamic Risk &amp; Overlay</b>", tbl_cell_style), Paragraph("risk_service.py, lan_service.py", tbl_code_style), Paragraph("5-factor risk computation + automatic elevation of targeted LAN/mobile devices in real-time network graphs.", tbl_cell_style)],
        [Paragraph("<b>8. XAI &amp; MITRE Playbooks</b>", tbl_cell_style), Paragraph("shap_explainer.py, recommendations/engine.py", tbl_code_style), Paragraph("TreeExplainer SHAP waterfalls (labeled 'shap' only when SHAP executes; 'rule_based' fallback otherwise) + MITRE playbooks.", tbl_cell_style)],
        [Paragraph("<b>9. Engine API &amp; Persistence</b>", tbl_cell_style), Paragraph("backend/app/main.py, routers/sim.py, live_evaluator.py", tbl_code_style), Paragraph("FastAPI REST + /sim/* endpoints, idempotent SQLite audit/campaign/eval storage, and monotonic seq /ws/network push.", tbl_cell_style)],
        [Paragraph("<b>10. SOC Web UI &amp; Labs</b>", tbl_cell_style), Paragraph("frontend/src/, cybershield_sim/", tbl_code_style), Paragraph("React 19 + Cytoscape 3.34 dark dashboard, Live Incident workbench, mobile auto-ID endpoint (:9001), generator (:9002).", tbl_cell_style)],
        [Paragraph("<b>11. Desktop Orchestrator</b>", tbl_cell_style), Paragraph("Launch CyberShield AI.bat, launcher.py, lab_doctor.py", tbl_code_style), Paragraph("Single-click Win32 Job-supervised launcher starting Stack or All-4 Lab, log tabs, mobile URL &amp; firewall rule helpers.", tbl_cell_style)],
    ]
    story.append(_styled_table(arch_rows, [95, 165, 262]))

    # ══════════════════════════════════════════════════════════════════════════
    # 3. LAYER-2 DISCOVERY, WEBSOCKETS, MOBILE AUTO-ID & LAN OVERLAY
    # ══════════════════════════════════════════════════════════════════════════
    story.append(Spacer(1, 4))
    story.append(Paragraph("3. Layer-2 Hardware Discovery, Mobile Auto-ID &amp; Real-Time Sync", h1_style))
    story.append(
        Paragraph(
            "Mobile phones (iOS / Android) and Windows Defender firewalls routinely drop ICMP echo pings, making ping-based sweeps "
            "blind to endpoints on Wi-Fi. <code>backend/app/services/scanner.py</code> solves this via direct Win32 <code>iphlpapi.dll "
            "SendARP</code> lookups across 128 parallel workers (~3.8–4.2 s per <code>/24</code> sweep). Host gateway detection queries OS routing "
            "tables (<code>route print 0.0.0.0</code>), while host hardware identification reads Windows Registry BIOS metadata cleanly "
            "without hardcoded host strings. Background scanning runs asynchronously off the FastAPI event loop (closing BUG-S8-01).",
            body_style,
        )
    )
    story.append(
        Paragraph(
            "<b>Mobile Browser Auto-Identification &amp; LAN Alert Overlay:</b> When demonstrating with a smartphone browser connected "
            "to PC-hosted <code>target.py (:9001)</code>, opening the target page from the phone automatically triggers <code>observe_viewer()</code> "
            "(when no explicit CLI <code>--id</code>/<code>--name</code> lock is set). The endpoint updates its identity to "
            "<code>Mobile Device (&lt;phone_ip&gt;)</code> (role <code>mobile</code>) while preserving <code>_bind_ip</code> so the engine's reach-back "
            "<code>GET /status</code> checks continue succeeding. On the Main Engine, <code>lan_service.py</code> (<code>_overlay_sim_state_on_lan_devices</code>) "
            "and <code>Dashboard.jsx</code> overlay active <code>/sim/*</code> incidents onto matching LAN/mobile nodes—raising normalized "
            "<code>dynamic_risk_score</code> to <code>0.96</code> (<code>critical</code>), rendering bright crimson <code>#ff1f3d</code> graph fills with pulsing halos "
            "and <code>[UNDER ATTACK]</code> badges in <code>NetworkGraph.jsx</code>, and displaying persistent <code>Network Under Attack</code> banners.",
            body_style,
        )
    )

    ws_rows = [
        [Paragraph("Event / Frame", tbl_hdr_style), Paragraph("Producer &amp; Trigger", tbl_hdr_style), Paragraph("Synchronized Client Behavior", tbl_hdr_style)],
        [Paragraph("sim_snapshot", tbl_code_style), Paragraph("WebSocket connect &amp; seq gap recovery", tbl_cell_style), Paragraph("Restores full devices, incident, campaigns, forecasts &amp; roster cleanly.", tbl_cell_style)],
        [Paragraph("connect / disconnect", tbl_code_style), Paragraph("SendARP peer arrival or 2-cycle absence", tbl_cell_style), Paragraph("Updates Cytoscape topology live and triggers bounded max-3 UI toast alerts.", tbl_cell_style)],
        [Paragraph("network_switch", tbl_code_style), Paragraph("Host subnet transition detected", tbl_cell_style), Paragraph("Clears stale LAN state and renders fresh subnet star topology.", tbl_cell_style)],
        [Paragraph("campaign_update / incident_properties", tbl_code_style), Paragraph("Detector fires PORT_SCAN / BURST / ML alert", tbl_cell_style), Paragraph("Updates Live Incident ladder, charts, crimson graph highlights, and banners.", tbl_cell_style)],
        [Paragraph("forecast_update / forecast_evaluated", tbl_code_style), Paragraph("forecaster_v1 run &amp; causal /sim/eval/hop join", tbl_cell_style), Paragraph("Refreshes top-3 candidate bars, SHAP/rule factors, and demo evaluation ledger.", tbl_cell_style)],
    ]
    story.append(_styled_table(ws_rows, [120, 165, 237]))

    # ══════════════════════════════════════════════════════════════════════════
    # 4. BENCHMARK ML MODEL ZOO (21-NODE CICIDS)
    # ══════════════════════════════════════════════════════════════════════════
    story.append(PageBreak())
    story.append(Paragraph("4. Benchmark AI Model Zoo (21-Node CICIDS2017 / 2018 Evaluation)", h1_style))
    story.append(
        Paragraph(
            "Across the 21-node enterprise campus benchmark (15 attack progression windows), the engine benchmarks six complementary "
            "architectures spanning gradient-boosted tabular trees, unsupervised anomaly detectors, inductive GraphSAGE convolutions "
            "(24,001 parameters on CUDA/CPU), 1-layer Temporal LSTM sequences (47,681 parameters), and the multi-factor Dynamic Risk Engine:",
            body_style,
        )
    )

    cicids_rows = [
        [
            Paragraph("Model Architecture", tbl_hdr_style),
            Paragraph("Top-1", tbl_num_style),
            Paragraph("Top-3", tbl_num_style),
            Paragraph("MRR", tbl_num_style),
            Paragraph("PR-AUC", tbl_num_style),
            Paragraph("ROC-AUC", tbl_num_style),
            Paragraph("Precision", tbl_num_style),
            Paragraph("Recall", tbl_num_style),
            Paragraph("F1", tbl_num_style),
        ],
        [Paragraph("<b>Dynamic Risk Engine</b>", tbl_cell_style)] + [Paragraph(f"<b>{v}</b>", tbl_num_style) for v in ("1.000", "1.000", "1.000", "1.000", "1.000", "1.000", "1.000", "1.000")],
        [Paragraph("XGBoost Supervised", tbl_cell_style)] + [Paragraph(v, tbl_num_style) for v in ("1.000", "1.000", "1.000", "1.000", "1.000", "0.933", "1.000", "0.966")],
        [Paragraph("Hybrid XGBoost + IF", tbl_cell_style)] + [Paragraph(v, tbl_num_style) for v in ("1.000", "1.000", "1.000", "1.000", "1.000", "0.933", "1.000", "0.966")],
        [Paragraph("GraphSAGE GNN (PyG)", tbl_cell_style)] + [Paragraph(v, tbl_num_style) for v in ("0.857", "0.929", "0.903", "0.432", "0.938", "1.000", "0.143", "0.250")],
        [Paragraph("Temporal LSTM", tbl_cell_style)] + [Paragraph(v, tbl_num_style) for v in ("0.571", "0.857", "0.713", "0.593", "0.921", "0.400", "0.571", "0.471")],
        [Paragraph("Heuristic Baseline", tbl_cell_style)] + [Paragraph(v, tbl_num_style) for v in ("1.000", "1.000", "1.000", "1.000", "1.000", "0.250", "1.000", "0.400")],
    ]
    story.append(_styled_table(cicids_rows, [128, 44, 44, 44, 52, 54, 54, 50, 52], highlight_rows=[(1, "#fef2f2")], align_center_from_col=1))
    story.append(
        Paragraph(
            "Zero-shot cross-dataset evaluation on CSE-CIC-IDS2018 (<code>ml/evaluation/generalization_test.py</code>) verified <b>Top-3 = 1.000</b> "
            "and <b>ROC-AUC = 0.856</b> without retraining on IDS2018 traffic distributions.",
            body_style,
        )
    )

    # ══════════════════════════════════════════════════════════════════════════
    # 5. NEXT-TARGET FORECASTING RESEARCH (campaigns_v1 & forecaster_v1)
    # ══════════════════════════════════════════════════════════════════════════
    story.append(Paragraph("5. Next-Target Forecasting Research (campaigns_v1 &amp; forecaster_v1)", h1_style))
    story.append(
        Paragraph(
            "To evaluate genuine stochastic lateral-movement prediction with zero data leakage, <code>research/campaign_sim/</code> "
            "synthesizes <b>5,000 multi-hop campaigns</b> (<code>17,458</code> hop transitions, hash <code>b87f673dff658c21</code>, seed <code>20260410</code>) "
            "across enterprise zones, Barabasi-Albert, small-world, and Erdos-Renyi topologies (8–60 nodes). A single <b>22-feature schema</b> "
            "(<code>research/forecast/features.py</code>: 13 topological/asset features + 9 behavioral stream features) drives both offline training "
            "and live backend inference (<code>forecast_service.py</code>), enforced by deterministic parity tests and AST static checks (<code>tools/check_no_leak.py</code>).",
            body_style,
        )
    )

    fcast_rows = [
        [
            Paragraph("Model / Baseline (Chronological Test, n=2,596, 5 Seeds)", tbl_hdr_style),
            Paragraph("Top-1 (95% CI)", tbl_num_style),
            Paragraph("Top-3", tbl_num_style),
            Paragraph("MRR", tbl_num_style),
            Paragraph("NDCG@3", tbl_num_style),
            Paragraph("ECE", tbl_num_style),
        ],
        [Paragraph("<b>Bayes-Optimal 1-Hop Ceiling</b> <i>(dataset overall)</i>", tbl_cell_style)] + [Paragraph(f"<b>{v}</b>", tbl_num_style) for v in ("0.52853 [0.521, 0.536]", "0.86442", "-", "-", "-")],
        [Paragraph("<b>Ensemble (calibrated forecaster_v1 tier)</b>", tbl_cell_style)] + [Paragraph(f"<b>{v}</b>", tbl_num_style) for v in ("0.41718 [0.398, 0.435]", "0.81317", "0.62608", "0.64816", "0.03668")],
        [Paragraph("GNN Scorer (GraphSAGE)", tbl_cell_style)] + [Paragraph(v, tbl_num_style) for v in ("0.41487 [0.395, 0.433]", "0.81240", "0.62518", "0.64713", "0.03731")],
        [Paragraph("GRU Sequence Scorer", tbl_cell_style)] + [Paragraph(v, tbl_num_style) for v in ("0.41448 [0.394, 0.433]", "0.81549", "0.62432", "0.64772", "0.04098")],
        [Paragraph("XGBoost Pairwise Ranker (forecaster_v1 export)", tbl_cell_style)] + [Paragraph(v, tbl_num_style) for v in ("0.41063 [0.390, 0.430]", "0.81741", "0.62233", "0.64731", "0.08602")],
        [Paragraph("Empirical Markov Chain (trained baseline)", tbl_cell_style)] + [Paragraph(v, tbl_num_style) for v in ("0.39099 [0.374, 0.409]", "0.80778", "0.61182", "0.63565", "0.20893")],
        [Paragraph("Shortest-Path Proximity Baseline", tbl_cell_style)] + [Paragraph(v, tbl_num_style) for v in ("0.38444 [0.369, 0.402]", "0.79083", "0.60309", "0.62198", "0.07571")],
        [Paragraph("Existing Risk Engine Baseline", tbl_cell_style)] + [Paragraph(v, tbl_num_style) for v in ("0.37635 [0.359, 0.394]", "0.72843", "0.57581", "0.58164", "0.25106")],
        [Paragraph("Degree Baseline", tbl_cell_style)] + [Paragraph(v, tbl_num_style) for v in ("0.11633 [0.104, 0.128]", "0.25385", "0.24896", "0.19387", "0.02340")],
        [Paragraph("Uniform Random Chance", tbl_cell_style)] + [Paragraph(v, tbl_num_style) for v in ("0.06780 [0.059, 0.078]", "0.16217", "0.17431", "0.12119", "0.03169")],
    ]
    story.append(_styled_table(fcast_rows, [202, 114, 52, 50, 54, 50], highlight_rows=[(1, "#fffbeb"), (2, "#f0fdf4")], align_center_from_col=1))
    story.append(Spacer(1, 5))

    story.append(
        Paragraph(
            "<b>Key Scientific Findings &amp; Honest Negative Control:</b> Across held-out campaigns (<code>mean lead time = 12.335 s</code>), the calibrated "
            "ensemble reduces Expected Calibration Error (ECE) by <b>85% vs the legacy Risk Engine</b> (<code>0.03668</code> vs <code>0.25106</code>). Under the purely unpredictable "
            "<code>uniform_random</code> attacker policy (<code>n_steps = 393</code>), <code>xgboost_ranker</code> obtains <code>0.32061</code> Top-1 (<code>[0.275, 0.366]</code>) vs <code>0.33233</code> 1-hop random chance, "
            "verifying zero route leakage. Feature ablations show static/topological priors carry primary rank signal (<code>topology_only = 0.41140</code> Top-1 vs "
            "<code>behaviour_only = 0.29237</code>), while internal lateral telemetry lifts ensemble Top-1 modestly by <code>+0.0042</code> (<code>0.41294 -&gt; 0.41718</code>).",
            body_style,
        )
    )

    story.append(Paragraph("Streaming Pattern Detector Benchmark (7,054 Unseen Noisy &amp; Decoy Windows)", h2_style))
    det_rows = [
        [
            Paragraph("Detector Engine (research/eval_detector.py)", tbl_hdr_style),
            Paragraph("Precision", tbl_num_style),
            Paragraph("Recall", tbl_num_style),
            Paragraph("F1 Score", tbl_num_style),
            Paragraph("ROC-AUC", tbl_num_style),
            Paragraph("PR-AUC", tbl_num_style),
            Paragraph("Mean / P95 Delay", tbl_num_style),
        ],
        [Paragraph("Rule Detector (PORT_SCAN / HIGH_RATE_BURST)", tbl_cell_style)] + [Paragraph(v, tbl_num_style) for v in ("1.00000", "0.07334", "0.13666", "0.68381", "0.68815", "1.693 s / 3.317 s")],
        [Paragraph("Isolation Forest (Benign Baseline)", tbl_cell_style)] + [Paragraph(v, tbl_num_style) for v in ("0.72020", "0.60339", "0.65664", "0.72043", "0.74429", "0.558 s / 3.179 s")],
        [Paragraph("<b>XGBoost Window Classifier</b>", tbl_cell_style)] + [Paragraph(f"<b>{v}</b>", tbl_num_style) for v in ("0.91227", "0.66291", "0.76785", "0.88957", "0.90378", "0.558 s / 3.179 s")],
        [Paragraph("Hybrid Rule + ML Detector", tbl_cell_style)] + [Paragraph(v, tbl_num_style) for v in ("0.91227", "0.66291", "0.76785", "0.88117", "0.89911", "0.558 s / 3.179 s")],
    ]
    story.append(_styled_table(det_rows, [176, 52, 48, 52, 52, 52, 90], highlight_rows=[(3, "#f0fdf4")], align_center_from_col=1))

    # Research Figures Grid (2x2 clean layout)
    fig1 = fit_image(RESEARCH_FIG_DIR / "fig1_model_comparison_ci.png", 252, 165)
    fig3 = fit_image(RESEARCH_FIG_DIR / "fig3_calibration_reliability.png", 252, 165)
    fig4 = fit_image(RESEARCH_FIG_DIR / "fig4_ablations_and_robustness.png", 252, 165)
    fig6 = fit_image(RESEARCH_FIG_DIR / "fig6_detector_roc_pr.png", 252, 165)
    if fig1 and fig3:
        story.append(Spacer(1, 6))
        fig_tbl1 = Table([[fig1, fig3]], colWidths=[260, 260])
        fig_tbl1.setStyle(TableStyle([("ALIGN", (0, 0), (-1, -1), "CENTER"), ("VALIGN", (0, 0), (-1, -1), "MIDDLE")]))
        story.append(KeepTogether([fig_tbl1, Paragraph("<b>Figures 1–2:</b> Multi-seed model Top-k comparison with 95% CIs vs Bayes ceiling (left) and temperature-scaled reliability curve (right).", caption_style)]))
    if fig4 and fig6:
        fig_tbl2 = Table([[fig4, fig6]], colWidths=[260, 260])
        fig_tbl2.setStyle(TableStyle([("ALIGN", (0, 0), (-1, -1), "CENTER"), ("VALIGN", (0, 0), (-1, -1), "MIDDLE")]))
        story.append(KeepTogether([fig_tbl2, Paragraph("<b>Figures 3–4:</b> Feature ablation &amp; telemetry noise robustness (left) and unseen noisy-window detector ROC/PR curves (right).", caption_style)]))

    # ══════════════════════════════════════════════════════════════════════════
    # 6. RISK, XAI & MITRE PLAYBOOKS
    # ══════════════════════════════════════════════════════════════════════════
    story.append(PageBreak())
    story.append(Paragraph("6. Dynamic Multi-Factor Risk, XAI &amp; MITRE ATT&amp;CK Playbooks", h1_style))
    story.append(
        Paragraph(
            "Static vulnerability scores ignore live threat telemetry. CyberShield AI ranks endpoints on a normalized <code>0.00–1.00</code> scale:",
            body_style,
        )
    )
    story.append(
        Paragraph(
            "DynamicRisk(d) = w_prob·P_attack(d) + w_crit·C_asset(d) + w_vuln·V_vuln(d) + w_expo·E_topo(d) + w_anom·A_anom(d) + 0.05",
            code_style,
        )
    )
    story.append(
        Paragraph(
            "• <b>Calibration Bands:</b> Low (<code>0.00–0.34</code> emerald), Medium (<code>0.35–0.59</code> amber), High (<code>0.60–0.79</code> orange), "
            "Critical (<code>0.80–1.00</code> pulsing crimson). Active lab alerts override impacted LAN/mobile nodes to &gt;= <code>0.96</code> (Critical).<br/>"
            "• <b>Honest Explainability Contract:</b> When XGBoost runs with SHAP available, <code>ForecastService</code> returns "
            "<code>explanation_type=\"shap\"</code> computed via <code>shap.TreeExplainer</code>. In lightweight portable environments or fallback "
            "baselines, outputs explicitly carry <code>explanation_type=\"rule_based\"</code> alongside <code>fallback_used</code> / <code>fallback_reason</code>.<br/>"
            "• <b>ATT&amp;CK Mitigations &amp; Detection Mapping:</b> Prescribes <b>M1038</b> (Restrict HTTP/SSH interfaces), <b>M1030</b> (AP Client Isolation "
            "&amp; VLAN segmentation), <b>M1041</b> (WPA3 + 802.11w PMF), and <b>M1042</b> (Credential rotation), mapped cleanly against Schema V2 alerts "
            "(<code>PORT_SCAN_PATTERN</code> T1046/TA0007, <code>HIGH_RATE_BURST</code> T1499, and <code>MULTI_STAGE_SEQUENCE</code>).",
            body_style,
        )
    )

    # ══════════════════════════════════════════════════════════════════════════
    # 7. DASHBOARD & LIVE 3-DEVICE LAB VISUALS
    # ══════════════════════════════════════════════════════════════════════════
    story.append(Paragraph("7. Interactive SOC Dashboard &amp; Live 3-Device Simulation Views", h1_style))
    story.append(
        Paragraph(
            "Built in React 19 + Vite 8 + Cytoscape 3.34 using an offline-safe dark glassmorphism system (<code>#0b0b14</code> canvas, WCAG &gt;= 4.5:1 "
            "text contrast, <code>prefers-reduced-motion</code> support, and zero external CDN calls). The captures below document both real LAN monitoring "
            "and synchronized 3-screen live lab execution:",
            body_style,
        )
    )

    img_lan = fit_image(IMAGES_DIR / "live_topology.png", 252, 155)
    img_shap = fit_image(IMAGES_DIR / "shap_explanation.png", 252, 155)
    if img_lan and img_shap:
        tbl_ui1 = Table([[img_lan, img_shap]], colWidths=[260, 260])
        tbl_ui1.setStyle(TableStyle([("ALIGN", (0, 0), (-1, -1), "CENTER"), ("VALIGN", (0, 0), (-1, -1), "MIDDLE")]))
        story.append(KeepTogether([tbl_ui1, Paragraph("<b>Figures 5–6:</b> Physical LAN SendARP topology &amp; risk ranking (left) and Tree SHAP feature waterfall inspection (right).", caption_style)]))

    img_live_inc = fit_image(SCREENSHOTS_DIR / "s8_live_incident_1366x768.png", 365, 210)
    img_mobile = fit_image(SCREENSHOTS_DIR / "s8_endpoint_mobile_390x844.png", 130, 210)
    if img_live_inc and img_mobile:
        tbl_ui2 = Table([[img_live_inc, img_mobile]], colWidths=[375, 145])
        tbl_ui2.setStyle(TableStyle([("ALIGN", (0, 0), (-1, -1), "CENTER"), ("VALIGN", (0, 0), (-1, -1), "MIDDLE")]))
        story.append(
            KeepTogether(
                [
                    tbl_ui2,
                    Paragraph(
                        "<b>Figures 7–8:</b> Live Incident Workbench (campaign timeline, attack properties, top-3 forecasts &amp; evaluation ledger, left) "
                        "synchronized with the responsive 390 px Mobile Monitored Endpoint screen (right).",
                        caption_style,
                    ),
                ]
            )
        )

    # ══════════════════════════════════════════════════════════════════════════
    # 8. COMPLETE API, /sim/* LAB & COMPANION REFERENCE
    # ══════════════════════════════════════════════════════════════════════════
    story.append(PageBreak())
    story.append(Paragraph("8. Comprehensive API, /sim/* Contract &amp; Companion Reference", h1_style))
    api_rows = [
        [Paragraph("Service / Route", tbl_hdr_style), Paragraph("Method", tbl_hdr_style), Paragraph("Contract / Purpose", tbl_hdr_style)],
        [Paragraph("/health, /api/network, /api/risk, /api/predictions", tbl_code_style), "GET", Paragraph("Engine health, LAN/Campus/Sim topologies (with LAN sim overlay), risk scores &amp; Top-K forecasts.", tbl_cell_style)],
        [Paragraph("/api/explanation/{id}, /api/recommendations/{id}, /api/attack-path/{id}", tbl_code_style), "GET", Paragraph("Tree SHAP or rule-based feature attributions, MITRE playbooks &amp; multi-hop paths.", tbl_cell_style)],
        [Paragraph("/api/evaluation, /api/timeline, /api/analyze", tbl_code_style), "GET / POST", Paragraph("Model benchmark comparison, 15 historical windows, and ad-hoc flow vector inference.", tbl_cell_style)],
        [Paragraph("/ws/network", tbl_code_style), "WS", Paragraph("Monotonic seq WebSocket broadcasting LAN discovery events &amp; lab sim_snapshot updates.", tbl_cell_style)],
        [Paragraph("/sim/ping, /sim/lab/roster", tbl_code_style), "GET", Paragraph("Preflight readiness check &amp; online endpoint roster with reach-back health flags (no leakage).", tbl_cell_style)],
        [Paragraph("/sim/register, /sim/ingest, /sim/state", tbl_code_style), "POST / GET", Paragraph("1.5 s heartbeat returning authoritative state; Schema V2 telemetry ingest (max 10 events); state snapshot.", tbl_cell_style)],
        [Paragraph("/sim/config, /sim/isolate/{id}, /sim/restore/{id}, /sim/restore-all, /sim/reset", tbl_code_style), "POST", Paragraph("Forecaster selection &amp; virtual containment controls (optional X-CyberShield-Lab-Token guard).", tbl_cell_style)],
        [Paragraph("/sim/verify/{id}, /sim/eval/hop, /sim/eval/summary, /sim/export/*", tbl_code_style), "POST / GET", Paragraph("Live endpoint mode verification, write-only eval ledger, small-n stats, and CSV/JSON provenance exports.", tbl_cell_style)],
        [Paragraph("Endpoint (:9001): /status, /sim/hit, /control/*, /api/identity, /events", tbl_code_style), "GET / POST", Paragraph("sim_demo_victim=true handshake, HTTP 503 when isolated, custom identity &amp; mobile auto-ID.", tbl_cell_style)],
        [Paragraph("Generator (:9002): /api/probe, /api/start, /api/stop, /api/state, /events", tbl_code_style), "GET / POST", Paragraph("Rate-capped (<= 2 req/s) seeded multi-hop synthetic campaign driver keeping routes private from engine.", tbl_cell_style)],
    ]
    story.append(_styled_table(api_rows, [195, 62, 265]))

    # ══════════════════════════════════════════════════════════════════════════
    # 9. SINGLE-CLICK LAUNCHER, SOAKS, HARDENING & VERIFICATION SUMMARY
    # ══════════════════════════════════════════════════════════════════════════
    story.append(Spacer(1, 2))
    story.append(Paragraph("9. Single-Click Operations, Performance Soaks &amp; Verification Evidence", h1_style))
    story.append(
        Paragraph(
            "<b>One-Click Windows Operation:</b> Double-click <code>Launch CyberShield AI.bat</code> (executing <code>launcher.py</code> inside a Win32 "
            "<code>KILL_ON_JOB_CLOSE</code> Job Object). Use <b>Start Backend + Frontend</b> for standard monitoring or <b>Start All 4 (Demo Lab)</b> "
            "(<code>--with-lab</code>) to boot all four apps with dynamic mobile identity auto-detection, live Endpoint/Generator console tabs, "
            "a <b>Copy Mobile URL</b> button (<code>http://&lt;LAN_IP&gt;:9001</code>), and a <b>Copy Firewall Rule</b> helper for Public Wi-Fi profiles. "
            "For multi-PC labs, <code>tools/lab_doctor.py</code> verifies Wi-Fi interface selection and reachability across hosts.",
            body_style,
        )
    )

    ver_rows = [
        [Paragraph("Verification Suite / Harness", tbl_hdr_style), Paragraph("Scope Covered", tbl_hdr_style), Paragraph("Observed Result", tbl_hdr_style)],
        [Paragraph("Frontend Lint, No-Leak &amp; Vite Build", tbl_cell_style), Paragraph("oxlint (19 files), AST ledger check (9 modules), vite build", tbl_cell_style), Paragraph("0 warnings / 0 errors; OK no-leak; built in 492 ms", tbl_cell_style)],
        [Paragraph("Launcher UI &amp; Lifecycle Suite", tbl_cell_style), Paragraph("launcher.py --ui-smoke, 2-app &amp; 4-app full-lab boot/attach/stop", tbl_cell_style), Paragraph("LAUNCHER_UI_SMOKE_OK; 2/2 passed in test_launcher.py", tbl_cell_style)],
        [Paragraph("Mobile Auto-ID, LAN Overlay, S2, S8 &amp; Contracts", tbl_cell_style), Paragraph("Mobile viewer detection, LAN overlay, Schema V2, Playwright 3-screen sync", tbl_cell_style), Paragraph("24/24 passed in 28.08 s (sub-second 3-screen sync)", tbl_cell_style)],
        [Paragraph("Core, S3–S7, S10 Hardening &amp; Companion E2E", tbl_cell_style), Paragraph("Campaign sim, forecast parity, detector, fault injection, AST audit", tbl_cell_style), Paragraph("49/49 passed (47 suite tests + 2 launcher tests)", tbl_cell_style)],
        [Paragraph("S1 Multi-PC Roster &amp; Lab Doctor Diagnostics", tbl_cell_style), Paragraph("IP route selection, UDP announce, preflight wrong-URL diagnostics", tbl_cell_style), Paragraph("6 passed, 3 deselected (inline Playwright ENV-WIN314-01)", tbl_cell_style)],
        [Paragraph("S9 60-Node Chromium FPS &amp; Soak (s9_perf_soak.py)", tbl_cell_style), Paragraph("1366x768 60-node/112-edge @ 2 WS batches/s + 25.4 s soak", tbl_cell_style), Paragraph("60.24 FPS (0 jank frames); +0.685 MB net heap delta", tbl_cell_style)],
        [Paragraph("S10 WebSocket Soak (s10_soak_check.py)", tbl_cell_style), Paragraph("411 waves / 42 campaigns / 624 WS frames over 25.03 s", tbl_cell_style), Paragraph("Mean WS lag 2.86 ms (p95 6.68 ms); 0 leaked threads", tbl_cell_style)],
        [Paragraph("S11 Live 3-Hop Multi-Endpoint Rehearsal", tbl_cell_style), Paragraph("10 automated runs across 5 live Python/Uvicorn servers", tbl_cell_style), Paragraph("10/10 passed; median detection 3.72 s; containment 0.14 s", tbl_cell_style)],
    ]
    story.append(_styled_table(ver_rows, [175, 195, 152], highlight_rows=[(8, "#f0fdf4")]))

    # ══════════════════════════════════════════════════════════════════════════
    # 10. SAFETY GUARDRAILS, LIMITATIONS & CONCLUSION
    # ══════════════════════════════════════════════════════════════════════════
    story.append(Spacer(1, 6))
    story.append(Paragraph("10. Ethical Boundaries, Honest Limitations &amp; Conclusion", h1_style))
    story.append(
        Paragraph(
            "• <b>Strict Non-Offensive Lab Safety:</b> All simulation traffic is synthetic JSON labeled with <code>provenance: lab_generated</code>; "
            "targets require the <code>sim_demo_victim: true</code> handshake; outbound calls target configured lab URLs only with explicit timeouts; "
            "zero <code>subprocess</code>/<code>eval</code>/<code>exec</code> paths exist on remote input.<br/>"
            "• <b>Transparent Limitations:</b> Live demo hit rates track tiny sample sizes (<code>demo statistics (small n)</code>); multi-seed generalization metrics "
            "come from synthetic <code>campaigns_v1</code> distributions rather than enterprise red-team captures; accelerated stress soaks (~25 s high-density waves) "
            "substituted for multi-hour idle holds; and global Python environments without XGBoost/SHAP automatically fall back cleanly to calibrated portable/rule baselines.<br/>"
            "• <b>Conclusion:</b> CyberShield AI demonstrates a cohesive, experimentally grounded, and operator-ready defensive SOC architecture—combining "
            "hardware-accurate LAN visibility, scientifically honest next-target forecasting, explainable attributions, and instant multi-device containment.",
            body_style,
        )
    )

    doc.build(story, canvasmaker=NumberedCanvas)
    print(f"Detailed PDF Report Successfully Generated: {PDF_OUTPUT_PATH} ({PDF_OUTPUT_PATH.stat().st_size} bytes)")


if __name__ == "__main__":
    build_pdf()
