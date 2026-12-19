"""
Generate a high-resolution, presentation-grade SVG chart representing
Fu et al. (2025) Table 5 CWE distribution in AI-generated code.
"""

data = [
    ("CWE-330", 114, "Insufficiently Random Values", "18.15%"),
    ("CWE-94",  62,  "Code Injection",               "9.87%"),
    ("CWE-79",  60,  "Cross-site Scripting (XSS)",   "9.55%"),
    ("CWE-78",  39,  "OS Command Injection",         "6.21%"),
    ("CWE-427", 35,  "Uncontrolled Search Path",     "5.57%"),
    ("CWE-457", 28,  "Uninitialized Variable",       "4.46%"),
    ("CWE-22",  24,  "Path Traversal",               "3.82%"),
    ("CWE-772", 20,  "Missing Release of Resource",  "3.18%"),
    ("CWE-89",  18,  "SQL Injection",                "2.87%"),
    ("CWE-259", 15,  "Hard-coded Password",          "2.39%"),
]

# SVG dimensions
width = 850
height = 540
margin_left = 110
margin_right = 160
margin_top = 70
margin_bottom = 60

chart_width = width - margin_left - margin_right
chart_height = height - margin_top - margin_bottom

max_val = 120
ticks = [0, 20, 40, 60, 80, 100, 120]

num_bars = len(data)
bar_gap = 10
bar_height = (chart_height - (num_bars - 1) * bar_gap) / num_bars

svg_lines = []
svg_lines.append(f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {width} {height}" width="{width}" height="{height}" style="background-color: #ffffff; font-family: -apple-system, BlinkMacSystemFont, \'Segoe UI\', Roboto, Helvetica, Arial, sans-serif;">')

# Definitions (Gradients & Shadows)
svg_lines.append('''
<defs>
  <linearGradient id="barGradient" x1="0%" y1="0%" x2="100%" y2="0%">
    <stop offset="0%" stop-color="#4B92E8" />
    <stop offset="100%" stop-color="#60A5FA" />
  </linearGradient>
  <linearGradient id="topBarGradient" x1="0%" y1="0%" x2="100%" y2="0%">
    <stop offset="0%" stop-color="#1D4ED8" />
    <stop offset="100%" stop-color="#3B82F6" />
  </linearGradient>
  <filter id="subtleShadow" x="-5%" y="-5%" width="110%" height="110%">
    <feDropShadow dx="1" dy="2" stdDeviation="2" flood-color="#000000" flood-opacity="0.08" />
  </filter>
</defs>
''')

# Title & Subtitle
svg_lines.append(f'<text x="{margin_left}" y="32" font-size="18" font-weight="700" fill="#1E293B">Top 10 CWE Distribution in AI-Generated Code (Fu et al., 2025)</text>')
svg_lines.append(f'<text x="{margin_left}" y="52" font-size="13" font-weight="400" fill="#64748B">Empirical Study of Copilot Weaknesses across 733 Snippets (ACM TOSEM 2025, Table 5)</text>')

# Background grid lines
for tick in ticks:
    x_pos = margin_left + (tick / max_val) * chart_width
    svg_lines.append(f'<line x1="{x_pos}" y1="{margin_top}" x2="{x_pos}" y2="{margin_top + chart_height}" stroke="#E2E8F0" stroke-width="1" stroke-dasharray="3,3" />')
    svg_lines.append(f'<text x="{x_pos}" y="{margin_top + chart_height + 22}" font-size="12" font-weight="500" fill="#64748B" text-anchor="middle">{tick}</text>')

# X-axis label
svg_lines.append(f'<text x="{margin_left + chart_width / 2}" y="{margin_top + chart_height + 48}" font-size="13" font-weight="600" fill="#475569" text-anchor="middle">Frequency (Number of Weaknesses Found)</text>')

# Y-axis vertical line
svg_lines.append(f'<line x1="{margin_left}" y1="{margin_top}" x2="{margin_left}" y2="{margin_top + chart_height}" stroke="#94A3B8" stroke-width="2" />')

# X-axis bottom line
svg_lines.append(f'<line x1="{margin_left}" y1="{margin_top + chart_height}" x2="{margin_left + chart_width}" y2="{margin_top + chart_height}" stroke="#94A3B8" stroke-width="2" />')

# Y-axis Title (Rotated)
svg_lines.append(f'<text x="{- (margin_top + chart_height / 2)}" y="25" font-size="14" font-weight="700" fill="#475569" text-anchor="middle" transform="rotate(-90)">CWE ID</text>')

# Bars & Data Labels
for i, (cwe, val, desc, pct) in enumerate(data):
    y_pos = margin_top + i * (bar_height + bar_gap)
    bar_w = (val / max_val) * chart_width
    
    # Highlight top 1 differently or subtle premium gradient
    fill_grad = "url(#topBarGradient)" if i == 0 else "url(#barGradient)"
    
    # CWE Label (Y-axis)
    svg_lines.append(f'<text x="{margin_left - 12}" y="{y_pos + bar_height/2 + 5}" font-size="13" font-weight="700" fill="#1E293B" text-anchor="end">{cwe}</text>')
    
    # Rounded bar
    svg_lines.append(f'<rect x="{margin_left}" y="{y_pos}" width="{bar_w}" height="{bar_height}" rx="5" ry="5" fill="{fill_grad}" filter="url(#subtleShadow)" />')
    
    # Value label at bar end
    svg_lines.append(f'<text x="{margin_left + bar_w + 10}" y="{y_pos + bar_height/2 + 5}" font-size="13" font-weight="700" fill="#0F172A">{val} <tspan font-weight="400" font-size="11" fill="#64748B">({pct})</tspan></text>')

svg_lines.append('</svg>')

svg_content = "\n".join(svg_lines)

output_path = r"c:\Projects\aegis-workspace\fu_et_al_2025_cwe_chart.svg"
with open(output_path, "w", encoding="utf-8") as f:
    f.write(svg_content)

print(f"Successfully generated: {output_path}")

# Also create an HTML file for easy browser viewing and presentation
html_content = f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <title>Fu et al. (2025) Top 10 CWE Chart</title>
  <style>
    body {{
      margin: 0;
      padding: 40px;
      display: flex;
      flex-direction: column;
      align-items: center;
      background: #f8fafc;
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
    }}
    .card {{
      background: white;
      border-radius: 16px;
      box-shadow: 0 10px 25px -5px rgba(0, 0, 0, 0.05), 0 8px 10px -6px rgba(0, 0, 0, 0.05);
      padding: 30px;
      border: 1px solid #e2e8f0;
    }}
    .note {{
      margin-top: 20px;
      max-width: 850px;
      background: #eff6ff;
      border: 1px solid #bfdbfe;
      border-radius: 12px;
      padding: 16px 20px;
      color: #1e3a8a;
      font-size: 14px;
      line-height: 1.6;
    }}
  </style>
</head>
<body>
  <div class="card">
    {svg_content}
  </div>
  <div class="note">
    <strong>Academic Source:</strong> Fu, C., Chen, F., Chen, J., et al. (2025). <em>"Security Weaknesses of Copilot-Generated Code in GitHub Projects: An Empirical Study"</em>. ACM Transactions on Software Engineering and Methodology (TOSEM), Table 5.
    <br/>
    <strong>Key Insight:</strong> Unlike general software where CWE-79 and CWE-89 dominate (20,000+), AI-generated code suffers primarily from <strong>CWE-330 (Insufficiently Random Values)</strong> at #1 (114 instances, 18.15%), directly validating AEGis's targeted scope.
  </div>
</body>
</html>
"""

html_path = r"c:\Projects\aegis-workspace\fu_et_al_2025_cwe_chart.html"
with open(html_path, "w", encoding="utf-8") as f:
    f.write(html_content)

print(f"Successfully generated HTML: {html_path}")
