// Orthographic cutaway. World units are metres, Z points up.
const PI = Math.PI
const clamp = (x,lo,hi) => Math.min(hi,Math.max(lo,x))
const rad = a => a * PI / 180
// Coordinates use the street as the front. Sensor locations and furniture are illustrative.
export const zones = [
  ['Living room',21.5,46,-3.3,2.1,1.05],
  ['Dining',21,49,-4.85,-4.4,1.05],
  ['Kitchen',21.4,51,-1.47,-4.8,1.05],
  ['CH1',19.5,45,4.6,.38,1.03],
  ['CH2',20,43,4.6,5.5,1.03],
  ['Entrance',20.5,47,.88,4.44,1],
  ['CH3',19,43,1.65,-1.83,1],
  ['CH4',19.5,46,1.6,2.03,1],
  ['Bathroom',22,63,-1.8,-2,1],
  ['Cave 1',15,61,1.78,.6,1],
  ['Cave 2',16,59,-1.76,-.8,1],
  ['Solar array',0,0,-3.85,1.82,4.16],
  ['Garden',8,72,-8,-2.45,.65],
  ['Porch',9,66,1.5,7.22,2.4]
]
export const layers = [[11,12,13],[0,1,2,3,4,5],[6,7,8],[9,10]]
export function camera(deg,top,level) {
  const a=rad(top ? 0 : deg), e=rad(top ? 90 : level===0 ? 28 : 39)
  const c=Math.cos(a),s=Math.sin(a),t=Math.sin(e),u=Math.cos(e)
  const [w,d,h,center]=[[18.2,19.5,7.3,2.2],[13.9,14.9,3.1,1.04],[7.45,8.52,2.8,1],[7.45,8.52,2.8,1]][level]
  const width=Math.abs(c)*w+Math.abs(s)*d, depth=Math.abs(s)*w+Math.abs(c)*d
  const span=Math.max(width*1.03,(depth*t+h*u)*1.23*1.035)
  const project=([x,y,z])=>[.5+(c*x-s*y)/span,.51+((s*x+c*y)*t-(z-center)*u)*1.23/span,(s*x+c*y)*u+z*t]
  return {c,s,t,u,project,span}
}

function geometry(cam,home) {
  const faces=[], shadows=[]
  let room=-1
  const ink=0x343b40, brass=0xc59353, oak=0xb7784d, pale=0xf5ebd7
  function face(p,color,k=1,glow=0) { faces.push([p,color,k,room,glow]) }
  function shade(x,y,w,d,strength=.34,blur=.18) {
    shadows.push([x,y,w*.5,d*.5,strength,blur])
  }
  // Loft a sequence of rounded horizontal profiles into a solid.
  function loft(x,y,profiles,color,glow=0,rotation=0) {
    let last
    const cr=Math.cos(rotation), sr=Math.sin(rotation)
    const n=profiles[0][3] ? 4 : 1
    for(const [z,w,d,r,ox=0,oy=0] of profiles) {
      const ring=[]
      for(let j=0;j<4;j++) for(let i=0;i<n;i++) {
        const a=(j+i/(n-1||1))*PI/2
        let X=(w/2-r)*(j===0||j===3?1:-1)+r*Math.cos(a)+ox
        let Y=(d/2-r)*(j<2?1:-1)+r*Math.sin(a)+oy
        ring.push([x+X*cr-Y*sr,y+X*sr+Y*cr,z])
      }
      if(last) for(let j=0;j<ring.length;j++) {
        const k=(j+1)%ring.length, a=last[j], b=last[k], v=ring[j]
        const nx=(b[1]-a[1])*(v[2]-a[2]), ny=-(b[0]-a[0])*(v[2]-a[2])
        const nz=(b[0]-a[0])*(v[1]-a[1])-(b[1]-a[1])*(v[0]-a[0])
        const len=Math.hypot(nx,ny,nz)
        if(len<.0000001 || nx*cam.s*cam.u+ny*cam.c*cam.u+nz*cam.t < 0) continue
        face([a,b,ring[k],v],color,clamp(.76+(-.18*nx+.08*ny+.27*nz)/len,.53,1.04),glow)
      }
      last=ring
    }
    face(last,color,1.03,glow)
  }
  function box(x,y,z,w,d,h,color,r=0,glow=0,rotation=0) {
    loft(x,y,[[z,w,d,r],[z+h,w,d,r]],color,glow,rotation)
  }
  function round(x,y,z,d,h,color,glow=0) { box(x,y,z,d,d,h,color,d/2,glow) }
  function cushion(x,y,z,w,d,h,col) {
    const r=Math.min(w/4,d/4,h*.3)
    loft(x,y,[[z,w-r,d-r,r],[z+r,w,d,r],[z+h-r,w,d,r],[z+h,w-r,d-r,r]],col)
  }
  function plant(x,y,z,size) {
    const f=size
    if(z<.1) shade(x,y,.49*f,.48*f)
    round(x,y,z,.42*f,.42*f,0xd39872)
    round(x,y,z+.42*f,.4*f,.02*f,0x594738)
    for(let i=0;i<11;i++) {
      const a=i*2.4, h=f*(.56+.07*(i%6)), b=z+f*.42
      const leaf=[0x476953,0x739659,0x326954,0x8cad73][i%4]
      loft(x,y,[[b,.04*f,.04*f,0],[b+h*.72,.17*f,.29*f,0,.24*f,0],[b+h,.014,.014,0,(.43-i*.025)*f,0]],leaf,0,a)
    }
  }
  function lamp(x,y,z) {
    round(x,y,z,.24,.05,brass)
    round(x,y,z,.04,.32,ink)
    loft(x,y,[[z+.26,.43,.43,.215],[z+.58,.32,.32,.16]],0xffe6bd,1)
  }

  function slab(x1,y1,x2,y2,id,col=0xe6bc8e) {
    room=-1
    const x=(x1+x2)/2,y=(y1+y2)/2,w=x2-x1,d=y2-y1
    box(x,y,-.35,w,d,.29,0x596573)
    box(x,y,-.065,w,d,.062,pale)
    room=id
    box(x,y,0,w,d,.02,col,0,-1)
    if(id===home.selected){
      for(const i of [-1,1]){
        box(x,y+i*(d/2-.155),.027,w-.26,.065,.016,0x68aaff,0,2)
        box(x+i*(w/2-.155),y,.027,.065,d-.26,.016,0x68aaff,0,2)
      }
    }
  }
  function wall(x1,y1,x2,y2,id,side=0,gap=0,h=1.18) {
    room=id
    const vertical=x1===x2, x=(x1+x2)/2,y=(y1+y2)/2,w=Math.abs(x1-x2)+Math.abs(y1-y2)
    if(side)h=(vertical?cam.s:cam.c)*side<-.05?2.54:.18
    if(cam.u<.05)h=.17
    function beam(offset,z,len,dz,color,depth=.17) {
      box(x+(vertical?0:offset),y+(vertical?offset:0),z,vertical?depth:len,vertical?len:depth,dz,color)
    }
    if(!gap||h<2)beam(0,0,w,h,0xf5ebd7)
    else {
      beam(0,0,w,.7,pale)
      beam(0,2.24,w,h-2.24,pale)
      for(const f of [-1,1]) beam(f*(w+gap)/4,.7,(w-gap)/2,1.54,pale)
      beam(0,.7,gap,1.54,0x84b0ca,.05)
      for(const f of [-1,0,1])beam(f*gap/2,.7,.07,1.54,0xfffcf4,.14)
      beam(0,.7,gap,.07,0xfffcf4,.29)
      const drop=1.52*(100-home.open[id])/100
      if(drop>0)beam(0,2.24-drop,gap,drop,0xbda288,.16)
    }
    beam(0,h,w,.055,0xfffbf2,.195)
    if(h>.2)shade(x,y,vertical?.16:w,vertical?w:.16,.32,.26)
  }
  function stairs(x,y,length,side=1){
    room=-1
    box(x,y,.025,length,1.01,.04,0x45454a)
    for(let i=0;i<13;i++)box(x+(i-6)*side*length/13,y,.06,length/13-.01,.96,.095+i*.077,oak)
    box(x,y-.51,.07,length,.08,1.2,pale)
  }
  function bed(x,y,id,dir=1) {
    room=id
    box(x,y,.028,2.96,2.36,.018,0xa69b8a,.08)
    shade(x,y,2.48,1.76,.55,.27)
    box(x,y,.08,2.44,1.87,.4,0x805945,.08)
    cushion(x+dir*1.19,y,.04,.16,2.02,1.14,0xb78a60)
    cushion(x,y,.41,2.41,1.87,.28,0xf7ebd8)
    cushion(x-dir*.27,y,.65,1.92,1.89,.2,0xfff6e1)
    for(let j of [-1,1]){
      cushion(x+dir*.82,y+.45*j,.69,.53,.8,.17,0xfffef2)
      box(x+dir*.91,y+1.23*j,.03,.49,.48,.44,oak,.04)
      lamp(x+dir*.91,y+1.23*j,.47)
    }
    cushion(x-dir*.77,y,.82,.71,1.91,.105,[0x5178a0,0xc17b58,0x6a8da4,0xb46a5a][id%4])
    for(let i=0;i<3;i++)box(x-dir*(.53+i*.06),y,.929,.018,1.84,.01,pale)
  }
  function bath(x,y,id){
    room=id
    shade(x,y,1.88,.84)
    box(x,y,.02,1.93,.89,.53,0xfffaf0,.16)
    box(x,y,.56,1.72,.72,.03,0x92bbc0,.18)
    round(x+.69,y,.6,.076,.07,ink)
  }
  if(home.level===1){
    slab(-5.45,-1.42,-.98,5.95,0)
    slab(-6.63,-7.1,-2.91,-1.42,1)
    slab(-2.91,-7.1,-.12,-2.31,2,0xdacdbb)
    slab(-2.91,-2.31,-.98,-1.42,1)
    slab(-.98,-1,2.6,5.95,5,0xdccdb8)
    slab(.25,5.95,2.6,7.13,5,0xdccdb8)
    slab(2.6,-1,6.53,2.14,3)
    slab(2.6,2.14,6.53,3.88,5,0xb6c8c0)
    slab(2.6,3.88,6.53,7.13,4)
    for(const args of [
      [-5.36,-1.42,-5.36,5.86,0,-1,3.24],[-5.45,5.86,-.98,5.86,0,1,1.57],
      [-6.55,-7,-6.55,-1.42,1,-1,2.32],[-6.63,-7,-2.91,-7,1,-1,1.63],
      [-2.91,-7,-.12,-7,2,-1,1.15],[-.21,-7,-.21,-2.31,2,1,1.55],
      [-6.63,-1.49,-5.36,-1.49,1,-1],[-2.91,-2.39,-.12,-2.39,2,1],
      [-1.07,-2.35,-1.07,-.95,0,1],[-.98,-.92,2.6,-.92,5,-1],
      [2.6,-.92,6.53,-.92,3,-1,1.82],[6.44,-1,6.44,2.14,3,1],
      [6.44,2.14,6.44,7.13,4,1],[2.6,7.04,6.53,7.04,4,1,1.68],
      [.25,7.04,2.6,7.04,5,1,1.12],[-.98,5.86,.34,5.86,5,1],
      [.34,5.86,.34,7.04,5,-1],[-.98,-.95,-.98,2.55,0],[-.98,3.61,-.98,5.91,0],
      [2.6,-.92,2.6,1.34,3],[2.6,3.91,2.6,7.02,4],[2.6,2.14,6.5,2.14,3],
      [3.42,3.88,6.52,3.88,4],[4,2.14,4,3.88,5],[-.98,2.96,1.74,2.96,5],
      [.06,.21,.06,2.96,5],[.06,1.96,1.89,1.96,5],[2.6,.2,1.62,.2,5]
    ])wall(...args)
    stairs(.81,-.32,3.3)
    bed(4.95,.58,3)
    bed(4.95,5.51,4)
    bath(5.23,2.96,5)
    plant(3.12,6.55,.03,.87)
    plant(-.39,5.32,.03,.91)
    room=5
    box(1.43,5.9,.025,1.58,1.38,.025,0x9b7a56)
    box(.59,1.04,.02,.85,1.37,.66,0xe7d9c9)
    room=1
    shade(-4.77,-4.24,1.23,2.57)
    for(let side of [-1,1])for(let i=-1;i<=1;i++) {
      const x=-4.77+side*.96,y=-4.24+i*.86
      shade(x,y,.5,.5)
      box(x,y,.06,.55,.53,.44,0x587597,.06)
      box(x+side*.23,y,.46,.12,.55,.51,0x405e81,.05)
    }
    for(let j of [-1,1])box(-4.77,-4.24+j*.89,.02,.88,.17,.76,ink)
    box(-4.77,-4.24,.78,1.32,2.64,.11,oak,.1)
    for(let j of [-1,1])for(let i=-1;i<=1;i++)round(-4.77+j*.41,-4.24+i*.86,.9,.38,.025,pale)
    plant(-4.77,-4.24,.91,.53)
    plant(-5.92,-6.42,.03,1.04)
    room=2
    box(-1.55,-6.49,.02,2.52,.83,.94,0x465f80)
    box(-1.55,-6.49,.96,2.58,.85,.085,pale)
    box(-1.59,-6.52,1.05,1.01,.57,.03,ink,.05)
    box(-.71,-4.3,.02,.85,3.51,.9,0x516f92)
    box(-.71,-4.3,.92,.89,3.52,.086,pale)
    box(-.71,-4.46,1.02,.68,.87,.02,ink)
    for(let x of [-.87,-.55])for(let y of [-4.66,-4.28])round(x,y,1.045,.23,.015,0x596064)
    box(-2.64,-4.61,.02,.49,2.38,1.02,oak)
    box(-2.64,-4.61,1.04,.55,2.52,.06,pale)
    box(-.79,-3.08,.03,.97,.99,2.24,0x9da2a0,.05)
    box(-1.28,-3.08,.84,.025,.97,.044,ink)
    plant(-2.59,-5.33,1.11,.48)
    room=0
    box(-3.23,2.35,.03,3.15,4.04,.017,0x965b40,.1)
    box(-3.23,2.35,.05,3,3.89,.02,0xffdfb9,.12)
    shade(-4.26,2.31,1.26,3.37,.47,.23)
    cushion(-4.31,2.31,.11,1.37,3.43,.34,0x4a6685)
    for(let i=0;i<3;i++){
      cushion(-4.14,1.27+i*1.02,.4,.99,1,.26,0x91aace)
      cushion(-4.79,1.27+i*1.02,.39,.39,1,.74,0x6885aa)
    }
    for(let y of [.72,3.91])cushion(-4.27,y,.31,1.41,.3,.49,0x617da1)
    cushion(-4.44,1.12,.66,.36,.53,.42,0xe79b58)
    cushion(-4.46,3.26,.66,.32,.64,.41,pale)
    shade(-2.78,2.16,.83,.83)
    round(-2.78,2.16,.075,.52,.33,0x724532)
    round(-2.78,2.16,.4,1.17,.09,oak)
    plant(-2.79,2.12,.49,.48)
    box(-1.4,1.51,.07,.55,2.26,.41,oak)
    box(-1.35,1.48,.5,.11,2,1.21,ink)
    box(-1.41,1.48,.57,.02,1.86,1.06,home.movie?0x609bd0:0x303743,0,home.movie?2:0)
    plant(-4.76,-.7,.02,1.2)
    plant(-1.74,5.23,.02,1.19)
    round(-4.51,4.78,.03,.35,.08,ink)
    round(-4.51,4.78,.1,.05,1.39,brass)
    round(-4.51,4.78,1.48,.64,.37,0xffddb5,1)
  }
  if(home.level>=2) {
    const upper=home.level===2,a=upper?8:10,b=upper?6:9,c=upper?7:9
    slab(-3.52,-4.13,-.09,1.22,a,0xb4c5c6)
    slab(-.09,-4.13,3.54,.02,b,upper?0xe4c89e:0xbbbdbf)
    slab(-.09,.02,3.54,4.12,c,upper?0xe4c89e:0xbbbdbf)
    wall(-3.44,-4.04,-.09,-4.04,a,-1,upper?1:0)
    wall(-.09,-4.04,3.52,-4.04,b,-1,upper?1.63:1.04)
    wall(-3.44,-4.04,-3.44,1.19,a,-1)
    wall(3.44,-4.04,3.44,4.09,b,1)
    wall(-.02,4.02,3.53,4.02,c,1,upper?1.56:0)
    wall(-3.52,1.13,-.09,1.13,a,1)
    wall(-.09,1.13,-.09,4.1,c,-1)
    wall(-.09,-4.11,-.09,-.85,a)
    stairs(-1.85,.54,3.02,-1)
    if(upper){
      wall(-.09,.02,3.54,.02,b)
      wall(-3.41,-.43,-1.05,-.43,a)
      bath(-1.84,-3.38,a)
      box(-2.87,-1.49,.03,.81,1.48,.78,oak)
      box(-2.87,-1.49,.81,.88,1.52,.11,pale)
      round(-2.87,-1.49,.93,.57,.07,0x93bac5)
      bed(1.88,-1.93,b)
      bed(1.88,2.1,c)
      plant(.42,-3.43,.04,.97)
      plant(.46,3.32,.04,.88)
    }else{
      room=10
      for(let j=0;j<3;j++){
        box(-2.76,-3.24+j*1.03,.04,1,1,1.18,0xb6b8bf,.05)
        box(-2.2,-3.24+j*1.03,.32,.11,.73,.68,ink,.05)
      }
      room=9
      round(1.03,3.07,.04,1.31,1.94,0x9caab5)
      round(1.03,3.07,1.45,1.34,.12,0x4c7887)
      for(let i=0;i<5;i++){
        box(2.84,-3.3+i*1.3,.03,.87,1.21,.92,oak)
        box(2.84,-3.3+i*1.3,.96,.8,1.14,.36,0xcb9b6b)
      }
      box(1.1,-3.78,.44,1.14,.37,1.18,0xeaf0f3)
      box(1.1,-3.56,1,.69,.08,.23,ink)
    }
  }
  if(home.level===0) {
    // Garden, west-facing dining extension, solar roof and the taller street gable
    const stucco=0xffefcf,clay=0xbb5935,trim=0xfffbef
    box(0,0,-.52,17.92,19.05,.49,0x646960,.33)
    box(0,0,-.04,17.9,19.03,.07,0x758e81,.3)
    box(.02,8.07,.04,17.73,2.64,.04,0xcac6b8)
    box(-6.48,2.13,.04,3.54,8.93,.05,0xd3c6b0)
    box(-3.17,-7.77,.04,8.96,2.04,.05,0xd3c6b0)
    for(let i=0;i<8;i++)box(-6.53,-1.7+i*1.12,.09,3.46,.025,.009,0x9e998c)
    for(const [x,y,w,d,h] of [[-2.85,2.24,5.25,7.44,2.85],[-3.38,-4.58,6.53,5.05,2.76],[-3.49,-1.74,4.01,1.3,2.77],[4.54,3.07,3.92,8.2,5.53],[1.13,1.98,3.19,6,3.17],[-.64,1.83,1.44,7.02,2.89],[1.31,1.9,3.01,5.88,3.69]]) {
      shade(x,y,w,d,.58,.64)
      box(x,y,.04,w,d,h,stucco)
    }
    box(.93,5.74,.07,3.53,.81,2.85,0xb6afa0)
    box(1.48,6.48,.06,2.31,1.22,2.87,0xb6afa0)
    for(let i=0;i<15;i++)box(1.49,7.1,.16+i*.185,2.31,.026,.016,0x847e76)
    box(1.51,7.12,1.07,1.13,.08,2.13,ink)
    box(1.51,7.19,1.04,.92,.05,1.99,0x636f78)
    box(1.56,6.51,2.95,2.62,1.47,.15,0x7b7b76)
    box(.9,5.78,2.95,3.67,1.04,.15,0x7b7b76)
    room=13
    box(1.5,7.23,2.44,.34,.19,.19,0xffedb5,0,1)
    room=-1
    function roof(x0,x1,x2,y0,y1,z0,z1,z2,hip=0) {
      // Asymmetric pitches with fascia, rows of tiles and optional clipped gable
      for(const [x,z,seam] of [[x0,z0,-1],[x2,z2,1]]){
        const at=(t,y,raise=0)=>[x+(x1-x)*t,y,z+(z1-z)*t+raise]
        const col=seam===-1?clay:0x9b472b
        const rows=Math.ceil(Math.abs(x-x1)/.29)
        for(let i=0;i<rows;i++){
          let a=i/rows,b=(i+1)/rows
          const end=t=>y1-Math.max(0,(t-.55)/.45)*hip
          face([at(a,y0),at(a,end(a)),at(b,end(b)),at(b,y0)],i%2?col:col+0x040302,1)
          face([at(a,y0,.012),at(a,end(a),.012),at(a+.09/rows,end(a+.09/rows),.012),at(a+.09/rows,y0,.012)],0x823c2a)
          face([at(a,end(a)),at(a,end(a),-.14),at(b,end(b),-.14),at(b,end(b))],0x773923)
        }
        for(const y of [y0+.26,y1-.26]){
          const max=y>0&&hip?.55:1
          face([at(0,y,-.09),at(max,y,-.09),[x1,y,z1-.09-(y>0?hip*.66:0)],[x1,y,Math.min(z-.12,3.53)],[x,y,Math.min(z-.12,3.53)]],stucco,y>0?.94:.78)
        }
        box(x,(y0+y1)/2,z-.14,.13,y1-y0,.16,0xe9e0ca)
      }
      if(hip)face([[x0+(x1-x0)*.55,y1,z0+(z1-z0)*.55],[x2+(x1-x2)*.55,y1,z2+(z1-z2)*.55],[x1,y1-hip,z1]],clay)
      box(x1,(y0+y1-hip)/2,z1-.04,.17,y1-y0-hip,.13,clay)
    }
    roof(-5.77,-2.14,.11,-2.05,6.24,3,4.38,3.58)
    roof(-6.91,-3.54,.18,-7.35,-1.38,2.95,4.16,2.95)
    roof(-1.78,4.48,6.82,-1.32,4.92,3.88,6.97,5.61)
    roof(2.28,4.48,6.82,4.68,7.44,5.61,6.97,5.61,.91)
    function panel(p,q,a,b,lift) {
      const pt=(t,y)=>[-5.77+3.63*t,y,3.1+1.38*t+lift]
      face([pt(p,a),pt(q,a),pt(q,b),pt(p,b)],0x263e60)
      for(let j=1;j<4;j++){
        const s=p+(q-p)*j/4
        const l=(t,y)=>{const v=pt(t,y); v[2]+=.01;return v}
        face([l(s,a),l(s+.004,a),l(s+.004,b),l(s,b)],0x637b91)
      }
    }
    for(let j=0;j<2;j++)for(let i=0;i<6;i++)panel(.065+j*.421,.474+j*.421,-1.29+i*1.12,-.20+i*1.12,.036)
    function windowAt(x,y,z,w,h,side,id,sign=1){
      room=-1
      function rect(dx,dy,up,W,H,color,g=0) {
        box(x+(side?-dy*sign:dx),y+(side?dx:dy*sign),z+up,side?.052:W,side?W:.052,H,color,0,g)
      }
      rect(0,0,0,w+.18,h+.12,trim)
      room=id
      rect(0,.039,.045,w,h,0x344964,1)
      room=-1
      for(const part of [-.25,0,.25])rect(w*part,.075,.05,part===0?.077:.028,h,trim)
      for(let i=1;i<4;i++)rect(0,.078,h*i/4,w,.035,trim)
      rect(0,.108,h+.02,w+.32,.16,trim)
      rect(0,.106,0,w+.24,.08,trim)
      let drop=h*(1-home.open[id]/100)
      if(drop>.03)rect(0,.121,h-drop,w,drop,0xc5b49e)
    }
    windowAt(4.52,7.19,.56,1.52,1.81,false,4)
    windowAt(4.52,7.19,3.4,1.03,1.77,false,7)
    windowAt(-2.39,5.99,.63,1.4,1.56,false,0)
    for(let y of [.42,2.6])windowAt(-5.5,y,.1,1.22,2.18,true,0)
    windowAt(-6.68,-4.52,.1,1.82,2.18,true,1)
    windowAt(-4.79,-7.13,.09,1.56,2.18,false,1,-1)
    windowAt(-1.45,-7.13,.98,1.13,1.22,false,2,-1)
    windowAt(4.5,-1.065,.51,1.6,1.71,false,3,-1)
    windowAt(4.5,-1.065,3.43,1.35,1.67,false,6,-1)
    windowAt(1.09,-1.13,1.47,1.14,.74,false,5,-1)
    for(const x of [-5.58,-.26,6.55])round(x,5.95,.09,.11,2.88,0xe1dbcb)
    function shrub(x,y,size) {
      shade(x,y,size*.8,size*.8,.47,.42)
      const green=[0x476734,0x6a873e,0x506f39,0x769442][Math.floor(Math.abs(23*x+11*y))%4]
      loft(x,y,[[.13,size*.68,size*.68,.27*size],[size*.64,size,size,.42*size],[size*1.06,size*.78,size*.78,.36*size],[size*1.13,size*.44,size*.44,.2*size]],green)
    }
    for(let i=0;i<16;i++){
      if(i!==9&&i!==10)shrub(-8.14+i*1.06,8.46,1.14+(i%3)*.07)
      if(i<11)shrub(8.13,7.24-i*1.07,1.25)
    }
    for(let x of [-7.88,-7.72,-6.61,-4.68,-3.7,-2.82,-1.65])shrub(x,6.59+Math.cos(x)*.35,1.04)
    for(const [x,w] of [[-3.98,9.42],[5.49,6.39]]){
      box(x,9.09,.08,w,.22,.71,0xe7d9bb)
      box(x,9.09,.81,w,.14,.56,0x4d565f)
    }
    for(const x of [.78,2.24])box(x,9.09,.07,.29,.28,1.7,pale)
    for(let i=0;i<10;i++)box(.98+i*.118,9.09,.08,.094,.1,1.36+Math.sin(i*.35)*.17,trim)
    round(-7.73,2.48,.04,.22,1.8,0x795844)
    for(let j=0;j<7;j++){
      const x=-7.65+.54*Math.cos(j*2.7),y=2.48+.65*Math.sin(j*2.7),z=1.5+j*.093
      loft(x,y,[[z-.46,.6,.6,.29],[z,1.28,1.28,.6],[z+.51,.68,.68,.33]],j%2?0x75875b:0x889768)
    }
    room=12
    for(let y of [-6.4,-1.4,4.7]){
      round(-8.16,y,.07,.11,.44,ink)
      round(-8.16,y,.5,.31,.29,0xffe6bc,1)
    }
  }

 return {faces,shadows}
}
// A small CPU depth buffer keeps the cutaway usable without a GPU or a network.
export function render(width,height,home,angle,top,picks=null) {
  // Optional parallel buffer: zero means background or a shared surface.
  // Write only after the same visibility test as the displayed pixel.
  if(picks) picks.fill(0)
  const cam=camera(angle,top,home.level)
  const {faces,shadows}=geometry(cam,home)
  const pixels=new Uint8ClampedArray(width*height*4)
  const depth=new Float32Array(width*height).fill(-100)
  const units=32, pitch=20*units
  const ao=new Float32Array(pitch*20*units).fill(1)
  for(const [x,y,hw,hd,opacity,r] of shadows) {
    const cx=(x+10)*units,cy=(y+10)*units,bw=hw*units,bd=hd*units,S=r*units
    for(let j=Math.max(0,Math.floor(cy-bd-2*S));j<Math.min(20*units,cy+bd+2*S);j++)
    for(let i=Math.max(0,Math.floor(cx-bw-2*S));i<Math.min(pitch,cx+bw+2*S);i++){
      const dx=Math.max(0,Math.abs(i-cx)-bw),dy=Math.max(0,Math.abs(j-cy)-bd)
      ao[j*pitch+i]*=1-opacity*Math.exp(-(dx*dx+dy*dy)/(S*S))
    }
  }
  const pos=p=>{const [x,y,z]=cam.project(p);return [x*width,y*height,z,...p]}
  const lit=home.levels.map(v=>v*.01)
  for(const [points,color,shade,id,kind] of faces){
    const verts=points.map(pos),a=verts[0]
    const red=(color>>16)&255,green=(color>>8)&255,blue=color&255
    const light=id<0?0:lit[id]
    const daylight=id<0 ? .98 : .525+home.open[id]*.00235
    for(let k=1;k+1<verts.length;k++) {
      const b=verts[k],c=verts[k+1]
      const x0=Math.max(0,Math.ceil(Math.min(a[0],b[0],c[0]))),x1=Math.min(width-1,Math.floor(Math.max(a[0],b[0],c[0])))
      const y0=Math.max(0,Math.ceil(Math.min(a[1],b[1],c[1]))),y1=Math.min(height-1,Math.floor(Math.max(a[1],b[1],c[1])))
      const bx=b[0]-a[0],by=b[1]-a[1],cx=c[0]-a[0],cy=c[1]-a[1]
      const det=bx*cy-cx*by
      if(Math.abs(det)<.00001)continue
      for(let j=y0;j<=y1;j++)for(let i=x0;i<=x1;i++){
        const s=((i-a[0])*cy-(j-a[1])*cx)/det,t=((j-a[1])*bx-(i-a[0])*by)/det
        if(s<-.00001||t<-.00001||s+t>1.00001)continue
        const l=1-s-t, p=j*width+i, d=a[2]*l+b[2]*s+c[2]*t
        if(d<depth[p])continue
        depth[p]=d
        if(picks) picks[p]=id+1
        const x=a[3]*l+b[3]*s+c[3]*t,y=a[4]*l+b[4]*s+c[4]*t,z=a[5]*l+b[5]*s+c[5]*t
        let v=shade
        if(z<.13&&z>=0) v*=ao[Math.floor((y+10)*units)*pitch+Math.floor((x+10)*units)]||1
        if(kind===-1){
          const tile=[2,5,8,9,10].includes(id), row=(y+10)/(tile ? .7 : .28), col=(x+7)/(tile ? .7 : 2)+(tile?0:Math.floor(row)*.423)
          if(row%1<.038||col%1<.009)v*=.84
          else v*=.98+.034*Math.cos(Math.floor(row)*7+Math.floor(col)*17)
        }
        let lum=light
        if(id>=0) {
          const ax=x-zones[id][3],ay=y-zones[id][4]
          lum*=.57+.66/(1+(ax*ax+ay*ay)*.23)
        }
        if(z>.1 && id>=0) v*=.91+.09*Math.min(1,z*.68)
        if(id>=0 && home.level!==0 && z>=0 && z<2.1) {
          const wallDist=Math.min(6-Math.abs(x),4.5-Math.abs(y))
          if(wallDist>0)v*=1-.15*Math.max(0,1-wallDist/.48)
        }
        const emitting=kind===1?light:kind===2?.75:0
        
        const q=p*4
        pixels[q]= red*v*(daylight*.88+lum*.58)+emitting*92
        pixels[q+1]=green*v*(daylight*.96+lum*.36)+emitting*75
        pixels[q+2]=blue*v*(daylight*1.1+lum*.12)+emitting*47
        pixels[q+3]=255
      }
    }
  }
  // Light pools on the worktop and a soft halo around each active lamp.
  const pools=home.level===0?[[1.5,7.23,2.44,13,1.13],[-8.16,-6.4,.51,12,1.1],[-8.16,-1.4,.51,12,1.1],[-8.16,4.7,.51,12,1.1]]:home.level===1?[[-4.5,4.8,1.66,0,.92],[-1.4,-5.7,1,2,1.25],[5.86,1.81,1,3,.69],[5.86,4.28,1,4,.69]]:[]
  for(const [x,y,z,room,r] of pools) {
    if(!lit[room])continue
    const [X,Y]=pos([x,y,z]), radius=r*width/cam.span
    for(let j=Math.max(0,Math.floor(Y-radius));j<Math.min(height,Y+radius);j++)
    for(let i=Math.max(0,Math.floor(X-radius));i<Math.min(width,X+radius);i++){
      const d=((i-X)**2+(j-Y)**2)/(radius*radius)
      if(d>1)continue
      const strength=lit[room]*(1-d)**3, p=4*(i+j*width)
      pixels[p]+=strength*99;pixels[p+1]+=strength*47;pixels[p+2]+=strength*6
    }
  }
  return pixels
}
// Completed hourly intervals since midnight, in Wh. No battery in this demo.
const used = [360,300,280,300,340,520,1260,1850,1210,680,850,1020,1740,1110,670,530]
const produced = [0,0,0,0,0,0,0,0,120,520,1340,2210,2580,2340,1820,980]
export const energy=used.map((use,i)=>{
  const pv=produced[i]
  return [Math.max(0,use-pv),pv,Math.max(0,pv-use),use]
})
// Stack endpoints in Wh. Export is a negative flow, never a second load.
export const stack=energy.map(([imp,pv,sold])=>[imp,imp+pv,-sold])
export const totals=[0,1,2].map(k=>energy.reduce((n,r)=>n+(k===2?-r[k]:r[k]),0))
const paris={timeZone:'Europe/Paris'}
const localTime=new Intl.DateTimeFormat('en-GB',{...paris,hour:'2-digit',minute:'2-digit',hourCycle:'h23'})
const localDay=new Intl.DateTimeFormat('en-GB',{...paris,weekday:'short',day:'numeric',month:'short'})
export function clockAt(date){
  const time=localTime.format(date)
  const [hours,minutes]=time.split(':').map(Number)
  return {time,day:localDay.format(date),shortHand:(hours%12)*30+minutes/2,longHand:minutes*6}
}
// One mode per conditioned zone. 0 = off, 1 = heat, 2 = cool.
export function setMode(h,id,mode) {
  if(id<0||id>=9||![0,1,2].includes(mode))return
  h.modes[id]=h.modes[id]===mode?0:mode
}
export function watts(h){
  const lights=h.levels.reduce((sum,v)=>sum+v*.12,0)
  const climate=h.modes.reduce((sum,m)=>sum+[0,680,520][m],0)
  return Math.round(310+lights+climate+(h.movie?72:0))
}
// Sample forecasts are intentionally separate from the clock and device API.
const sampleDays=[
  ['Partly cloudy',9,4,20,11],
  ['Showers',8,3,75,18],
  ['Cloudy',7,2,30,13],
  ['Sunny',10,3,5,8],
  ['Drizzle',8,5,60,15]
]
const civilDate=new Intl.DateTimeFormat('en-CA',{...paris,year:'numeric',month:'2-digit',day:'2-digit'})
const weekday=new Intl.DateTimeFormat('en-GB',{timeZone:'UTC',weekday:'short'})
export function forecastDays(instant){
  const parts=Object.fromEntries(civilDate.formatToParts(instant).map(x=>[x.type,x.value]))
  return sampleDays.map(([condition,high,low,rain,wind],i)=>{
    // Add civil days, never 24-hour increments to a local instant.
    const noon=new Date(Date.UTC(+parts.year,+parts.month-1,+parts.day+i,12))
    return {date:noon.toISOString().slice(0,10),label:i?weekday.format(noon):'Today',condition,high,low,rain,wind}
  })
}
