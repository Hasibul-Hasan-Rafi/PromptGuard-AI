import os
from PIL import Image, ImageDraw

def create_shield_icon(size: int) -> Image.Image:
    img = Image.new("RGBA", (size, size), (0, 0, 0, 0))
    draw = ImageDraw.Draw(img)
    
    # Padding
    pad = max(1, size // 10)
    w = size - 2 * pad
    h = size - 2 * pad
    
    # Shield coordinates relative to padding
    # Top edge, right vertical down, curve to bottom point, curve up to left vertical, top edge
    x0, y0 = pad, pad
    x1, y1 = size - pad, size - pad
    cx = size // 2
    
    # Shield shape points
    # Point 1: top-left
    # Point 2: top-right
    # Point 3: mid-right
    # Point 4: bottom-center tip
    # Point 5: mid-left
    points = [
        (x0 + w * 0.1, y0),
        (x1 - w * 0.1, y0),
        (x1, y0 + h * 0.45),
        (cx, y1),
        (x0, y0 + h * 0.45),
    ]
    
    # Fill shield with solid enterprise indigo (#2563eb)
    draw.polygon(points, fill=(37, 99, 235, 255))
    
    # Inner accent polygon
    inner_pad = max(1, size // 8)
    inner_points = [
        (cx, y0 + inner_pad),
        (x1 - inner_pad, y0 + h * 0.42),
        (cx, y1 - inner_pad),
    ]
    # Highlight right half with brighter cyan (#06b6d4)
    draw.polygon(inner_points, fill=(6, 182, 212, 240))
    
    # Shield emblem / checkmark in center
    check_w = max(1, size // 12)
    # Checkmark coords
    c1 = (cx - w * 0.22, y0 + h * 0.45)
    c2 = (cx - w * 0.05, y0 + h * 0.62)
    c3 = (cx + w * 0.25, y0 + h * 0.30)
    draw.line([c1, c2, c3], fill=(255, 255, 255, 255), width=max(1, check_w), joint="curve")
    
    return img

def main():
    os.makedirs("extension/icons", exist_ok=True)
    sizes = [16, 32, 48, 128]
    for s in sizes:
        icon = create_shield_icon(s)
        icon.save(f"extension/icons/icon{s}.png", "PNG")
        print(f"Generated extension/icons/icon{s}.png ({s}x{s})")
        
    # Also write SVG version
    svg_content = '''<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 128 128" width="128" height="128">
  <defs>
    <linearGradient id="pgShield" x1="0%" y1="0%" x2="100%" y2="100%">
      <stop offset="0%" stop-color="#2563eb" />
      <stop offset="100%" stop-color="#06b6d4" />
    </linearGradient>
  </defs>
  <path d="M 20 16 L 108 16 C 114 16 118 20 118 26 L 118 64 C 118 92 64 116 64 116 C 64 116 10 92 10 64 L 10 26 C 10 20 14 16 20 16 Z" fill="url(#pgShield)" />
  <polyline points="36,62 54,80 92,42" fill="none" stroke="#ffffff" stroke-width="12" stroke-linecap="round" stroke-linejoin="round" />
</svg>'''
    with open("extension/icons/icon.svg", "w", encoding="utf-8") as f:
        f.write(svg_content)
    print("Generated extension/icons/icon.svg")

if __name__ == "__main__":
    main()
