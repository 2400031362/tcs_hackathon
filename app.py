
import streamlit as st
import pandas as pd
import hashlib
from datetime import datetime
from io import BytesIO

from reportlab.lib.pagesizes import A4
from reportlab.platypus import (
    SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle
)
from reportlab.lib import colors
from reportlab.lib.styles import getSampleStyleSheet

from detector import analyze_file


# ---------------- PAGE CONFIG ----------------

st.set_page_config(
    page_title="MalwareGuard",
    page_icon="🛡️",
    layout="wide"
)


# ---------------- CUSTOM CSS ----------------

st.markdown("""
<style>
.stApp {
    background-color: #0b1120;
    color: white;
}
h1, h2, h3 {
    color: #38bdf8 !important;
}
.stButton button {
    background-color: #0891b2;
    color: white;
    border-radius: 8px;
}
</style>
""", unsafe_allow_html=True)


# ---------------- SESSION STATE ----------------

if "scan_history" not in st.session_state:
    st.session_state.scan_history = []


# ---------------- PDF REPORT ----------------

def create_pdf(result):

    buffer = BytesIO()
    doc = SimpleDocTemplate(buffer, pagesize=A4)

    styles = getSampleStyleSheet()
    elements = []

    elements.append(
        Paragraph("MalwareGuard Security Analysis Report", styles["Title"])
    )
    elements.append(Spacer(1, 15))

    data = [
        ["Analysis Field", "Result"],
        ["Filename", result["filename"]],
        ["SHA-256", result["sha256"]],
        ["File Size", f'{result["size"]} bytes'],
        ["Risk Score", f'{result["score"]}/100'],
        ["Verdict", result["verdict"]],
        ["Entropy", str(result["entropy"])],
        ["Signature Status", result["signature"]["status"]]
    ]

    pe = result["pe_analysis"]

    data.extend([
        ["Valid PE", str(pe["is_pe"])],
        ["Architecture", pe["architecture"]],
        ["PE Sections", str(pe["section_count"])],
        ["Imported Functions", str(pe["import_count"])]
    ])

    table = Table(data, colWidths=[160, 340])

    table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#164e63")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
        ("PADDING", (0, 0), (-1, -1), 7),
        ("VALIGN", (0, 0), (-1, -1), "TOP")
    ]))

    elements.append(table)
    elements.append(Spacer(1, 15))

    elements.append(
        Paragraph("Detected Indicators", styles["Heading2"])
    )

    if result["findings"]:
        for finding in result["findings"]:
            elements.append(Paragraph("- " + finding, styles["Normal"]))
            elements.append(Spacer(1, 5))
    else:
        elements.append(
            Paragraph("No suspicious indicators found.", styles["Normal"])
        )

    elements.append(Spacer(1, 15))

    elements.append(
        Paragraph("PE Section Details", styles["Heading2"])
    )

    for section in pe["sections"]:
        details = (
            f'{section["name"]}: Virtual Size={section["virtual_size"]}, '
            f'Raw Size={section["raw_size"]}, '
            f'Executable={section["executable"]}, '
            f'Writable={section["writable"]}'
        )
        elements.append(Paragraph(details, styles["Normal"]))
        elements.append(Spacer(1, 5))

    elements.append(Spacer(1, 10))

    elements.append(
        Paragraph(
            "Disclaimer: Static heuristic analysis cannot guarantee "
            "that a file is safe or malicious.",
            styles["Italic"]
        )
    )

    doc.build(elements)
    buffer.seek(0)

    return buffer


# ---------------- HEADER ----------------

st.title("🛡️ MalwareGuard")
st.subheader("Intelligent File Threat Analysis System")

st.write(
    "Upload a file to perform defensive static analysis "
    "and identify potentially suspicious characteristics."
)

st.divider()


# ---------------- DASHBOARD METRICS ----------------

history = st.session_state.scan_history

total_scans = len(history)

high_risk = sum(
    1 for item in history if item["verdict"] == "High Risk"
)

suspicious = sum(
    1 for item in history if item["verdict"] == "Suspicious"
)

col1, col2, col3 = st.columns(3)

col1.metric("Total Scans", total_scans)
col2.metric("High Risk Files", high_risk)
col3.metric("Suspicious Files", suspicious)

st.divider()


# ---------------- FILE UPLOAD ----------------

st.header("📁 Upload File for Analysis")

uploaded_file = st.file_uploader(
    "Choose a file",
    type=None
)

MAX_FILE_SIZE = 10 * 1024 * 1024

if uploaded_file is not None:

    file_data = uploaded_file.getvalue()

    if len(file_data) > MAX_FILE_SIZE:

        st.error("File exceeds the 10 MB upload limit.")

    else:

        result = analyze_file(uploaded_file.name, file_data)

        result["scan_time"] = datetime.now().strftime(
            "%d-%m-%Y %H:%M:%S"
        )

        scan_id = hashlib.sha256(
            (uploaded_file.name + result["sha256"]).encode()
        ).hexdigest()

        existing_ids = [
            item["scan_id"]
            for item in st.session_state.scan_history
        ]

        if scan_id not in existing_ids:

            result["scan_id"] = scan_id
            st.session_state.scan_history.append(result)

        st.success("File analysis completed!")

        st.divider()

        # ---------------- SCAN RESULTS ----------------

        st.header("📊 Scan Results")

        col1, col2, col3, col4 = st.columns(4)

        col1.metric("Risk Score", f'{result["score"]}/100')
        col2.metric("Verdict", result["verdict"])
        col3.metric("File Size", f'{result["size"]} bytes')
        col4.metric("File Entropy", result["entropy"])

        if result["verdict"] == "High Risk":
            st.error("🚨 High-risk indicators detected!")

        elif result["verdict"] == "Suspicious":
            st.warning("⚠️ Suspicious characteristics detected.")

        else:
            st.success("✅ No suspicious indicators found.")

        st.divider()

        # ---------------- SHA256 ----------------

        st.subheader("🔐 SHA-256 Hash")
        st.code(result["sha256"])

        st.divider()

        # ---------------- ENTROPY ----------------

        st.subheader("📈 Entropy Analysis")

        entropy = result["entropy"]

        if result["size"] < 1024:
            st.info(
                "Insufficient file data for reliable entropy interpretation."
            )
        else:
            st.progress(min(entropy / 8, 1.0))

            if entropy >= 7.2:
                st.warning(
                    "High entropy - possible packed or encrypted content."
                )
            elif entropy >= 6.0:
                st.warning("Moderate entropy detected.")
            else:
                st.success("Low entropy detected.")

        st.write("Entropy Value:", entropy, "bits per byte")

        st.divider()

        # ---------------- SIGNATURE VERIFICATION ----------------

        st.subheader("🧬 File Signature Verification")

        signature = result["signature"]

        sig_col1, sig_col2 = st.columns(2)

        sig_col1.metric(
            "Detected File Type",
            signature["actual_type"]
        )

        sig_col2.metric(
            "Verification Status",
            signature["status"]
        )

        if signature["status"] == "Match":
            st.success(signature["message"])
        elif signature["status"] == "Mismatch":
            st.error(signature["message"])
        else:
            st.info(signature["message"])

        st.divider()

        # ---------------- PE ANALYSIS ----------------

        st.header("🔬 Windows PE Executable Analysis")

        pe = result["pe_analysis"]

        if pe["is_pe"]:

            st.success("Valid PE executable structure identified.")

            pe_col1, pe_col2, pe_col3 = st.columns(3)

            pe_col1.metric("Architecture", pe["architecture"])
            pe_col2.metric("Number of Sections", pe["section_count"])
            pe_col3.metric("Imported Functions", pe["import_count"])

            st.subheader("📦 Section Analysis")

            if pe["sections"]:

                section_data = []

                for section in pe["sections"]:

                    section_data.append({
                        "Section": section["name"],
                        "Virtual Size": section["virtual_size"],
                        "Raw Size": section["raw_size"],
                        "Readable": section["readable"],
                        "Writable": section["writable"],
                        "Executable": section["executable"]
                    })

                st.dataframe(
                    pd.DataFrame(section_data),
                    use_container_width=True,
                    hide_index=True
                )

            st.subheader("📚 Imported DLLs and Functions")

            if pe["imports"]:

                for item in pe["imports"]:

                    with st.expander(item["dll"]):

                        if item["functions"]:
                            st.write(item["functions"])
                        else:
                            st.info("No named imported functions.")

            else:
                st.info("No imported DLL functions found.")

            st.subheader("⚠️ PE Analysis Warnings")

            if pe["warnings"]:

                for warning in pe["warnings"]:
                    st.warning(warning)

            else:
                st.success("No configured PE indicators detected.")

        elif pe["error"]:

            st.warning(pe["error"])

        else:

            st.info(
                "This file is not a supported Windows PE executable. "
                "PE analysis is available for EXE, DLL and SYS files."
            )

        st.divider()

        # ---------------- DETECTED INDICATORS ----------------

        st.subheader("🔎 Detected Indicators")

        if result["findings"]:

            for finding in result["findings"]:
                st.warning("⚠️ " + finding)

        else:

            st.success("No suspicious indicators found.")

        st.divider()

        # ---------------- PDF REPORT ----------------

        st.subheader("📄 Security Report")

        pdf_file = create_pdf(result)

        st.download_button(
            label="📥 Download Security Report",
            data=pdf_file,
            file_name="MalwareGuard_Report.pdf",
            mime="application/pdf"
        )


# ---------------- SCAN HISTORY ----------------

st.divider()

st.header("📋 Scan History")

if st.session_state.scan_history:

    history_data = []

    for item in reversed(st.session_state.scan_history):

        history_data.append({
            "Filename": item["filename"],
            "Scan Time": item["scan_time"],
            "Risk Score": item["score"],
            "Verdict": item["verdict"],
            "Entropy": item["entropy"],
            "Signature": item["signature"]["status"],
            "SHA-256": item["sha256"]
        })

    df = pd.DataFrame(history_data)

    st.dataframe(
        df,
        use_container_width=True,
        hide_index=True
    )

    if st.button("🗑️ Clear Scan History"):

        st.session_state.scan_history = []
        st.rerun()

else:

    st.info("No files scanned yet.")


# ---------------- FOOTER ----------------

st.divider()

st.caption(
    "MalwareGuard | Defensive Static File Analysis | "
    "Analysis is heuristic and cannot guarantee file safety."
)
