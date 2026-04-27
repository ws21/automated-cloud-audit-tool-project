import os
from reportlab.lib.pagesizes import letter
from reportlab.lib.colors import green, red, grey
from reportlab.pdfgen import canvas


def generate_pdf(results, email, region):

    base_dir = os.path.dirname(os.path.dirname(__file__))
    report_dir = os.path.join(base_dir, "reports")

    os.makedirs(report_dir, exist_ok=True)

    file_path = os.path.join(report_dir, f"audit_report_{email}.pdf")

    c = canvas.Canvas(file_path, pagesize=letter)

    # Title
    c.setFont("Helvetica-Bold", 22)
    c.drawString(150, 750, "AWS Security Audit Report")

    # User Info
    c.setFont("Helvetica", 12)
    c.drawString(50, 710, f"User Email : {email}")
    c.drawString(50, 690, f"AWS Region : {region}")

    # Line
    c.line(40, 670, 560, 670)

    y = 640

    score = 0
    total = len(results)

    # Table Header
    c.setFont("Helvetica-Bold", 13)
    c.drawString(50, y, "Security Rule")
    c.drawString(420, y, "Status")

    y -= 25

    for r in results:

        rule = r["rule"]
        status = r["status"]

        c.setFont("Helvetica", 11)
        c.setFillColorRGB(0, 0, 0)

        c.drawString(50, y, rule)

        if status:
            c.setFillColor(green)
            c.drawString(420, y, "PASS")
            score += 1
        else:
            c.setFillColor(red)
            c.drawString(420, y, "FAIL")

        y -= 25

    # Security Score
    c.setFillColorRGB(0, 0, 0)

    score_text = f"Security Score : {score}/{total}"

    c.setFont("Helvetica-Bold", 14)
    c.drawString(50, y - 20, score_text)

    # Progress Bar
    bar_x = 50
    bar_y = y - 50
    bar_width = 400
    bar_height = 15

    percentage = score / total
    filled = bar_width * percentage

    c.setFillColor(grey)
    c.rect(bar_x, bar_y, bar_width, bar_height, fill=True)

    c.setFillColor(green)
    c.rect(bar_x, bar_y, filled, bar_height, fill=True)

    # Footer
    c.setFillColorRGB(0, 0, 0)
    c.setFont("Helvetica", 10)
    c.drawString(200, 60, "@ Automated Cloud Security Audit 2026")

    c.save()

    return file_path