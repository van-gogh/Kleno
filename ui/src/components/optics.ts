// SPDX-License-Identifier: GPL-3.0-or-later
// Linear combinations of absorbed, transmitted and reflected light in a unit sphere.
const tones = {
  ice: [[12,34,77],[40,127,202],[157,234,254]],
  titanium: [[37,42,51],[148,159,175],[245,247,250]],
  amber: [[84,48,27],[197,130,65],[255,226,161]],
  gold: [[113,56,21],[233,149,55],[255,228,152]],
}
export type Tone = keyof typeof tones
const peak = (x: number) => Math.exp(-x*x)

export function material(n: number, tone: Tone) {
  const surface = document.createElement("canvas")
  surface.width = surface.height = n
  const ctx = surface.getContext("2d")!
  const pixels = ctx.createImageData(n,n)
  const [dark, mid, light] = tones[tone]
  for (let v = 0; v < n; v++) for (let u = 0; u < n; u++) {
    const x = (u+.5)*2/n-1, y = (v+.5)*2/n-1
    const r = Math.hypot(x,y)
    if (r > 1) continue
    const z = Math.sqrt(1-r*r)
    const key = Math.max(0, -.44*x-.71*y+.55*z)
    const back = Math.max(0, .42*x+.84*y+.28*z)
    const arc = y + .27*x + .27*z - .26*Math.sin(x*3.7+z*3.2)
    const glint = peak((x+.41)/.23)*peak((y+.57)/.14)
    const reflection = peak((z-.43)/.13)*key**3 + .6*peak((z-.26)/.1)*back**4
    const caustic = peak((r-.73+.13*x)/.14)*back**3 + .48*peak((arc-.75)/.14)*back
    const depth = .6+.25*z-.5*peak((x-.38)/.4)*peak((y-.34)/.42)
    const scatter = .76*key**3 + .34*back**5 + .32*peak(arc/.32) + .12*peak((arc+.26)/.055)
    const rim = (1-z)**2
    const transmitted = caustic*.79 + .41*reflection + .3*key**8 + rim*.62
    const white = glint*.49 + .48*peak((z-.52)/.038)*key**9 + .32*peak((z-.35)/.026)*back**8
      + peak((r-.986)/.012)*(.1 + key*.28)
      + .68*peak((z-.42)/.018)*peak((x+.65)/.27)*peak((y+.62)/.31)
      + .36*peak((z-.34)/.025)*peak((x-.7)/.15)*peak((y-.6)/.25)
      + .19*peak((arc-.7)/.045)*back**3
    const k = (v*n+u)*4
    for (let c=0; c<3; c++) {
      const value = dark[c]*depth + mid[c]*scatter + light[c]*transmitted
      pixels.data[k+c] = value + (255-Math.min(255,value))*white
    }
    pixels.data[k+3] = Math.min(255, (1-r)*n*128)
  }
  ctx.putImageData(pixels,0,0)
  return surface
}

// Refract two broad ribbons and their thin inner highlights toward the rim.
export function ribbon(n: number, tone: Tone, layer: number) {
  const canvas = document.createElement("canvas")
  canvas.width = canvas.height = n
  const ctx = canvas.getContext("2d")!
  ctx.translate(n/2,n/2)
  ctx.scale(n/2,n/2)
  const tint = tones[tone][2].join(",")
  const width = (layer ? .44 : .24)*(tone === "titanium" ? .72 : 1)
  for (let i=-70; i<=70; i++) {
    const t = i/70
    const d = width*t
    const strength = peak(t*1.9) + 1.8*peak((t+.44)/.073) + .52*peak((t+.61)/.045)
    ctx.strokeStyle = "rgba("+tint+","+(.038*strength)+")"
    ctx.lineWidth = width*.076
    ctx.beginPath()
    ctx.moveTo(-1,.02)
    ctx.bezierCurveTo(-.62,-.64+d*.65, -.16,.75+d, .47,.14+d*.68)
    ctx.quadraticCurveTo(.8,-.18+d*.4, .98,-.16)
    ctx.stroke()
  }
  return canvas
}
