"""Convert rectified plan traces to metres. Standard library only."""
import argparse
import json
import math
from pathlib import Path

def require(test, message):
    if not test:
        raise ValueError(message)

def number(x):
    require(type(x) in (float, int) and math.isfinite(x), "expected a finite number")
    return x

def pair(p):
    require(isinstance(p, list) and len(p) == 2, "expected a pair")
    return number(p[0]), number(p[1])

def cross(a, b, p):
    return (b[0]-a[0])*(p[1]-a[1]) - (p[0]-a[0])*(b[1]-a[1])

def on_edge(a, b, p):
    return abs(cross(a,b,p)) < 1e-8 and all(min(x,y) <= z <= max(x,y) for x,y,z in zip(a,b,p))

def intersects(a,b,c,d):
    if on_edge(a,b,c) or on_edge(a,b,d) or on_edge(c,d,a) or on_edge(c,d,b):
        return True
    return cross(a,b,c)*cross(a,b,d)<0 and cross(c,d,a)*cross(c,d,b)<0

def check_ring(ring):
    n = len(ring)
    require(n >= 3 and len(set(map(tuple, ring))) == n, "invalid or repeated vertex")
    edges = list(zip(ring, ring[1:]+ring[:1]))
    area2 = sum(a[0]*b[1]-b[0]*a[1] for a,b in edges)
    require(abs(area2)>1e-6, "zero area")
    for i, (a,b) in enumerate(edges):
        prev = ring[i-1]
        require(not on_edge(prev,a,b) and not on_edge(a,b,prev), "backtracking edge")
        for j in range(i+2,n):
            if i==0 and j==n-1:
                continue
            require(not intersects(a,b,*edges[j]), "crossing edges")
    return edges

def inside(edges, p):
    x,y = p
    odd = False
    for a,b in edges:
        if on_edge(a,b,p):
            return True
        if (a[1]>y) != (b[1]>y) and x < a[0]+(b[0]-a[0])*(y-a[1])/(b[1]-a[1]):
            odd = not odd
    return odd

def convert(data):
    ox,oy = pair(data['origin_px'])
    bx,by = pair(data['x_axis_px'])
    length = math.hypot(bx-ox,by-oy)
    distance = number(data['distance_m'])
    require(length>0 and distance>0, "positive baseline required")
    ux,uy = (bx-ox)/length,(by-oy)/length
    scale = distance/length
    def xy(p):
        x,y = pair(p)
        dx,dy = x-ox,y-oy
        return [round(number(scale*q),4) for q in (dx*ux+dy*uy,-dx*uy+dy*ux)]
    check = number(data['check_y_m'])
    require(check>0, "positive Y reference required")
    residual = math.dist(xy(data['check_px']), [0,check])
    require(residual<=max(.03,.01*check), "Y check failed, rectify or remeasure")
    seen = set()
    def unique(value):
        require(isinstance(value,str) and value.strip() and value not in seen, "empty or duplicate ID")
        seen.add(value)
        return value
    rooms = []
    for r in data['rooms']:
        room_id = unique(r['id'])
        ring = list(map(xy,r['outline_px']))
        edges = check_ring(ring)
        anchors = []
        for a in r.get('anchors',[]):
            p = xy(a['xy_px'])
            require(inside(edges,p), "anchor outside "+room_id)
            anchors.append(dict(id=unique(a['id']), xyz_m=p+[number(a['z_m'])]))
        rooms.append(dict(id=room_id, outline_m=ring, anchors=anchors))
    require(rooms, "empty plan")
    return dict(schema=1, level=data['level'], metres_per_pixel=scale,
                check_error_m=round(residual,4), rooms=rooms)

if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('trace', type=Path)
    parser.add_argument('-o','--output',type=Path)
    args = parser.parse_args()
    try:
        result = json.dumps(convert(json.loads(args.trace.read_text(encoding="utf-8-sig"))),
                            allow_nan=False,indent=2)
    except (ValueError, KeyError, TypeError, OSError, OverflowError) as exc:
        parser.error(str(exc))
    if args.output:
        with args.output.open('x',encoding='utf-8') as f:
            print(result,file=f)
    else:
        print(result)
