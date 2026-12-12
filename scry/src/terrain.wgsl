struct Vertex {
    @builtin(position) pos: vec4f,
    @location(0) field: vec3f,
    @location(1) xz: vec2f,
}

// Same world-to-camera transform as scry_core::space::project.
@vertex fn vertex(@location(0) ground: vec4f, @location(1) field: vec3f,
                  @location(2) camera: vec4f) -> Vertex {
    let x = ground.x * cos(camera.x) + ground.z * sin(camera.x);
    let z = ground.z * cos(camera.x) - ground.x * sin(camera.x);
    let y = ground.y + ground.w;
    let v = y * cos(camera.y) - z * sin(camera.y);
    let d = camera.z + y * sin(camera.y) + z * cos(camera.y);
    return Vertex(vec4f(2.2*x*camera.w, 2.2*v, 180.0, d), field, ground.xz);
}

// Oklab inverse at fixed C=.006, h=145 degrees. Target is sRGB.
fn basalt(l: f32) -> vec3f {
    let a = -0.004915;
    let b = 0.003441;
    let v = vec3f(l+0.396338*a+0.215804*b, l-0.105561*a-0.063854*b,
                  l-0.089484*a-1.291486*b);
    let c = v*v*v;
    return vec3f(dot(c,vec3f(4.076742,-3.307712,0.230970)),
                 dot(c,vec3f(-1.268438,2.609757,-0.341319)),
                 dot(c,vec3f(-0.004196,-0.703419,1.707615)));
}
@fragment fn fragment(v: Vertex) -> @location(0) vec4f {
    let height = v.field.x;
    let entropy = v.field.y;
    let spin = v.field.z;
    let level = round(height / 8.0);
    let ridge = 1.0-smoothstep(0.0, max(fwidth(entropy), 0.001), abs(entropy-0.55));
    let gradient = vec2f(dpdx(spin),dpdy(spin));
    let phase = atan2(gradient.y,gradient.x+0.000001) + 14.0 * spin;
    let arc = smoothstep(0.50,0.65,abs(spin))*smoothstep(0.84,0.98,cos(phase*2.0));
    let l = clamp(0.147 + min(level,0.0)*0.005 + max(level,0.0)*0.001
                  + 0.018*max(arc,ridge),0.105,0.165);
    return vec4f(basalt(l),1.0);
}
