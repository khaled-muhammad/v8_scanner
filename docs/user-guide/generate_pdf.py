#!/usr/bin/env python3
"""
V-8 Scanner User Guide PDF Generator
Uses WeasyPrint to convert HTML to A4 PDF
"""

import os
import sys
from pathlib import Path

def generate_pdf():
    try:
        from weasyprint import HTML, CSS
        from weasyprint.text.fonts import FontConfiguration
    except ImportError:
        print("Error: WeasyPrint is not installed.")
        print("Install with: pip install weasyprint")
        sys.exit(1)
    
    # Paths
    script_dir = Path(__file__).parent
    html_file = script_dir / "index.html"
    css_file = script_dir / "style.css"
    output_file = script_dir / "V8-Scanner-User-Guide.pdf"
    
    if not html_file.exists():
        print(f"Error: {html_file} not found")
        sys.exit(1)
    
    print("🚀 V-8 Scanner User Guide PDF Generator")
    print("=" * 40)
    print(f"📄 Input:  {html_file}")
    print(f"🎨 Style:  {css_file}")
    print(f"📁 Output: {output_file}")
    print()
    
    # Configure fonts
    font_config = FontConfiguration()
    
    # Generate PDF
    print("⏳ Generating PDF...")
    
    html = HTML(filename=str(html_file), base_url=str(script_dir))
    
    css_list = []
    if css_file.exists():
        css_list.append(CSS(filename=str(css_file), font_config=font_config))
    
    html.write_pdf(
        str(output_file),
        stylesheets=css_list,
        font_config=font_config
    )
    
    # Check output
    if output_file.exists():
        size_mb = output_file.stat().st_size / (1024 * 1024)
        print(f"✅ PDF generated successfully!")
        print(f"📊 File size: {size_mb:.2f} MB")
        print(f"📂 Location: {output_file}")
    else:
        print("❌ PDF generation failed")
        sys.exit(1)

if __name__ == "__main__":
    generate_pdf()
