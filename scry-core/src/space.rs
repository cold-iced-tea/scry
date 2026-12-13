/// The point the camera turns around: between the strand and the shore plain.
pub const LOOK_Y: f32 = -560.0;
/// The reference shore plain below the strand.
pub const PLAIN_Y: f32 = -1250.0;

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Camera {
    pub yaw: f32,
    pub pitch: f32,
    pub dist: f32,
}

impl Default for Camera {
    fn default() -> Self {
        Self {
            yaw: -0.55,
            pitch: 0.38,
            dist: 2550.0,
        }
    }
}

impl Camera {
    pub fn turn(&mut self, dyaw: f32, dpitch: f32) {
        if dyaw.is_finite() {
            let next = self.yaw + dyaw;
            if next.is_finite() {
                self.yaw = next;
            }
        }
        if dpitch.is_finite() {
            let next = self.pitch + dpitch;
            if next.is_finite() {
                self.pitch = next.clamp(0.10, 1.35);
            }
        }
    }

    pub fn zoom(&mut self, d: f32) {
        if d.is_finite() {
            let next = self.dist + d;
            if next.is_finite() {
                self.dist = next.clamp(800.0, 6200.0);
            }
        }
    }

    pub fn reset(&mut self) {
        *self = Self::default();
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Projected {
    pub x: f32,
    pub y: f32,
    pub scale: f32,
    pub depth: f32,
}

pub(crate) fn rotate_x([x, y, z]: [f32; 3], angle: f32) -> [f32; 3] {
    let (sin, cos) = angle.sin_cos();
    [x, y * cos - z * sin, y * sin + z * cos]
}

pub(crate) fn rotate_y([x, y, z]: [f32; 3], angle: f32) -> [f32; 3] {
    let (sin, cos) = angle.sin_cos();
    [x * cos + z * sin, y, -x * sin + z * cos]
}

pub const NEAR_CLIP: f32 = 180.0;

pub fn project(cam: &Camera, [px, py, pz]: [f32; 3], w: f32, h: f32) -> Projected {
    let safe_w = if w.is_finite() && w > 0.0 { w } else { 0.0 };
    let safe_h = if h.is_finite() && h > 0.0 { h } else { 0.0 };
    let fallback = Projected {
        x: safe_w * 0.5,
        y: safe_h * 0.5,
        scale: 0.0,
        depth: 0.0,
    };
    if !is_finite3([px, py, pz])
        || !w.is_finite()
        || !h.is_finite()
        || w <= 0.0
        || h <= 0.0
        || !cam.yaw.is_finite()
        || !cam.pitch.is_finite()
        || !cam.dist.is_finite()
    {
        return fallback;
    }
    let [x, y, depth] = rotate_x(rotate_y([px, py - LOOK_Y, pz], cam.yaw), cam.pitch);
    if !x.is_finite() || !y.is_finite() || !depth.is_finite() {
        return fallback;
    }
    let distance = (cam.dist + depth).max(NEAR_CLIP);
    let scale = 1.1 * h / distance;
    let sx = w / 2.0 + x * scale;
    let sy = h / 2.0 - y * scale;
    if !sx.is_finite() || !sy.is_finite() || !scale.is_finite() {
        return fallback;
    }
    Projected {
        x: sx,
        y: sy,
        scale,
        depth,
    }
}

fn is_finite3(p: [f32; 3]) -> bool {
    p[0].is_finite() && p[1].is_finite() && p[2].is_finite()
}

/// Project a 3D polyline while clipping every segment against the camera near plane
/// (`cam.dist + depth >= NEAR_CLIP`) before perspective division so behind-camera
/// control points never explode rays across the viewport.
///
/// Returns separate clipped sub-polylines (`Vec<Vec<[f32; 2]>>`) whenever the curve
/// exits behind `NEAR_CLIP` (or hits a non-finite vertex) and re-enters in front,
/// preventing spurious chords across disconnected visible segments.
pub fn project_polyline_clipped(
    cam: &Camera,
    pts3d: &[[f32; 3]],
    w: f32,
    h: f32,
) -> (Vec<Vec<[f32; 2]>>, f32) {
    if pts3d.is_empty()
        || !w.is_finite()
        || !h.is_finite()
        || w <= 0.0
        || h <= 0.0
        || !cam.yaw.is_finite()
        || !cam.pitch.is_finite()
        || !cam.dist.is_finite()
    {
        return (Vec::new(), 0.0);
    }
    let to_cam = |p: [f32; 3]| -> [f32; 3] {
        let [cx, cy, depth] = rotate_x(rotate_y([p[0], p[1] - LOOK_Y, p[2]], cam.yaw), cam.pitch);
        [cx, cy, cam.dist + depth]
    };
    let to_screen = |[cx, cy, dist]: [f32; 3]| -> [f32; 2] {
        let scale = 1.1 * h / dist.max(NEAR_CLIP);
        [w * 0.5 + cx * scale, h * 0.5 - cy * scale]
    };

    let mut strips: Vec<Vec<[f32; 2]>> = Vec::new();
    let mut current: Vec<[f32; 2]> = Vec::with_capacity(pts3d.len());
    let mut depth_sum = 0.0_f64;
    let mut count = 0usize;
    let mut prev: Option<[f32; 3]> = None;

    let flush = |current: &mut Vec<[f32; 2]>, strips: &mut Vec<Vec<[f32; 2]>>| {
        if current.len() >= 2 {
            strips.push(std::mem::take(current));
        } else {
            current.clear();
        }
    };

    for &p in pts3d {
        if !is_finite3(p) {
            flush(&mut current, &mut strips);
            prev = None;
            continue;
        }
        let curr = to_cam(p);
        if !is_finite3(curr) {
            flush(&mut current, &mut strips);
            prev = None;
            continue;
        }
        let curr_in = curr[2] >= NEAR_CLIP;
        match prev {
            None => {
                if curr_in {
                    let sp = to_screen(curr);
                    if sp[0].is_finite() && sp[1].is_finite() {
                        current.push(sp);
                        depth_sum += f64::from(curr[2] - cam.dist);
                        count += 1;
                    }
                }
            }
            Some(pr) => {
                let prev_in = pr[2] >= NEAR_CLIP;
                if prev_in && curr_in {
                    let sp = to_screen(curr);
                    if sp[0].is_finite() && sp[1].is_finite() {
                        current.push(sp);
                        depth_sum += f64::from(curr[2] - cam.dist);
                        count += 1;
                    } else {
                        flush(&mut current, &mut strips);
                    }
                } else if prev_in && !curr_in {
                    let denom = curr[2] - pr[2];
                    if denom.is_finite() && denom.abs() > 1e-12 {
                        let t = ((NEAR_CLIP - pr[2]) / denom).clamp(0.0, 1.0);
                        let hit = [
                            pr[0] + t * (curr[0] - pr[0]),
                            pr[1] + t * (curr[1] - pr[1]),
                            NEAR_CLIP,
                        ];
                        if is_finite3(hit) {
                            let sp = to_screen(hit);
                            if sp[0].is_finite() && sp[1].is_finite() {
                                current.push(sp);
                                depth_sum += f64::from(NEAR_CLIP - cam.dist);
                                count += 1;
                            }
                        }
                    }
                    flush(&mut current, &mut strips);
                } else if !prev_in && curr_in {
                    flush(&mut current, &mut strips);
                    let denom = curr[2] - pr[2];
                    if denom.is_finite() && denom.abs() > 1e-12 {
                        let t = ((NEAR_CLIP - pr[2]) / denom).clamp(0.0, 1.0);
                        let hit = [
                            pr[0] + t * (curr[0] - pr[0]),
                            pr[1] + t * (curr[1] - pr[1]),
                            NEAR_CLIP,
                        ];
                        if is_finite3(hit) {
                            let sp_hit = to_screen(hit);
                            let sp_curr = to_screen(curr);
                            if sp_hit[0].is_finite()
                                && sp_hit[1].is_finite()
                                && sp_curr[0].is_finite()
                                && sp_curr[1].is_finite()
                            {
                                current.push(sp_hit);
                                current.push(sp_curr);
                                depth_sum += f64::from(NEAR_CLIP - cam.dist)
                                    + f64::from(curr[2] - cam.dist);
                                count += 2;
                            }
                        }
                    }
                }
            }
        }
        prev = Some(curr);
    }
    flush(&mut current, &mut strips);

    if strips.is_empty() || count == 0 {
        return (Vec::new(), 0.0);
    }
    let avg_depth = (depth_sum / count as f64) as f32;
    if !avg_depth.is_finite() {
        return (Vec::new(), 0.0);
    }
    (strips, avg_depth)
}

/// First-person free-fly camera (`WASD` + mouse look + smooth zip-line glide).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct FlyCamera {
    pub pos: [f32; 3],
    pub yaw: f32,
    pub pitch: f32,
}

impl Default for FlyCamera {
    fn default() -> Self {
        Self {
            pos: [0.0, LOOK_Y + 240.0, 2150.0],
            yaw: 0.0,
            pitch: -0.08,
        }
    }
}

impl FlyCamera {
    pub fn forward(&self) -> [f32; 3] {
        let (sy, cy) = self.yaw.sin_cos();
        let (sp, cp) = self.pitch.sin_cos();
        [-sy * cp, sp, -cy * cp]
    }

    pub fn right(&self) -> [f32; 3] {
        let (sy, cy) = self.yaw.sin_cos();
        [cy, 0.0, -sy]
    }

    pub fn look(&mut self, dyaw: f32, dpitch: f32) {
        if dyaw.is_finite() {
            let next = self.yaw + dyaw;
            if next.is_finite() {
                self.yaw = next;
            }
        }
        if dpitch.is_finite() {
            let next = self.pitch + dpitch;
            if next.is_finite() {
                self.pitch = next.clamp(-1.35, 1.35);
            }
        }
    }

    pub fn move_local(&mut self, forward: f32, right: f32, up: f32) {
        if !forward.is_finite() || !right.is_finite() || !up.is_finite() {
            return;
        }
        let f = self.forward();
        let r = self.right();
        let next = [
            self.pos[0] + f[0] * forward + r[0] * right,
            self.pos[1] + f[1] * forward + up,
            self.pos[2] + f[2] * forward + r[2] * right,
        ];
        if is_finite3(next) {
            self.pos = next;
        }
    }

    pub fn distance_to(&self, p: [f32; 3]) -> f32 {
        if !is_finite3(p) || !is_finite3(self.pos) {
            return 0.0;
        }
        let dx = f64::from(p[0]) - f64::from(self.pos[0]);
        let dy = f64::from(p[1]) - f64::from(self.pos[1]);
        let dz = f64::from(p[2]) - f64::from(self.pos[2]);
        let d = dx.hypot(dy).hypot(dz) as f32;
        if d.is_finite() { d } else { f32::MAX }
    }

    pub fn reset(&mut self) {
        *self = Self::default();
    }
}

/// Project a 3D world point through a first-person `FlyCamera`.
/// Returns `None` if behind the camera's near plane.
pub fn project_fly(cam: &FlyCamera, p: [f32; 3], w: f32, h: f32) -> Option<Projected> {
    if !is_finite3(p)
        || !is_finite3(cam.pos)
        || !cam.yaw.is_finite()
        || !cam.pitch.is_finite()
        || !w.is_finite()
        || !h.is_finite()
        || w <= 0.0
        || h <= 0.0
    {
        return None;
    }
    let dx = p[0] - cam.pos[0];
    let dy = p[1] - cam.pos[1];
    let dz = p[2] - cam.pos[2];
    if !dx.is_finite() || !dy.is_finite() || !dz.is_finite() {
        return None;
    }
    // Rotate world delta into camera space (-yaw around Y, then -pitch around X).
    let [rx, ry, rz] = rotate_y([dx, dy, dz], -cam.yaw);
    let [cx, cy, cz] = rotate_x([rx, ry, rz], -cam.pitch);
    // Camera looks down -Z, so forward distance is -cz.
    let depth = -cz;
    if !depth.is_finite() || depth <= 45.0 {
        return None;
    }
    let focal = 0.95 * h;
    let scale = focal / depth;
    let x = w * 0.5 + cx * scale;
    let y = h * 0.5 - cy * scale;
    if !x.is_finite() || !y.is_finite() || !scale.is_finite() {
        return None;
    }
    Some(Projected { x, y, scale, depth })
}

/// Hybrid Anchor-Orbit + POI Focus-Fly + Distance-Scaled WASD camera (`Roll = 0°` strictly enforced).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct OrbitCamera {
    pub target: [f32; 3],
    pub yaw: f32,
    pub pitch: f32,
    pub dist: f32,
}

impl Default for OrbitCamera {
    fn default() -> Self {
        Self {
            target: [0.0, LOOK_Y + 60.0, 0.0],
            yaw: -0.22,
            pitch: 0.28,
            dist: 2450.0,
        }
    }
}

impl OrbitCamera {
    pub fn eye(&self) -> [f32; 3] {
        let (sy, cy) = self.yaw.sin_cos();
        let (sp, cp) = self.pitch.sin_cos();
        [
            self.target[0] + self.dist * sy * cp,
            self.target[1] + self.dist * sp,
            self.target[2] + self.dist * cy * cp,
        ]
    }

    pub fn turn(&mut self, dyaw: f32, dpitch: f32) {
        if dyaw.is_finite() {
            let next = self.yaw + dyaw;
            if next.is_finite() {
                self.yaw = next;
            }
        }
        if dpitch.is_finite() {
            let next = self.pitch + dpitch;
            if next.is_finite() {
                self.pitch = next.clamp(-1.45, 1.45);
            }
        }
    }

    /// Logarithmic POI zoom: step proportional to current distance (Mackinlay et al. 1990).
    pub fn zoom_log(&mut self, factor: f32) {
        if factor.is_finite() && factor > 0.0 {
            let next = self.dist * factor;
            if next.is_finite() {
                self.dist = next.clamp(140.0, 5600.0);
            }
        }
    }

    /// Camera-relative horizontal/vertical pan with soft bounding-sphere tether (`2.5x`).
    pub fn pan_local(&mut self, forward: f32, right: f32, up: f32) {
        if !forward.is_finite()
            || !right.is_finite()
            || !up.is_finite()
            || !self.yaw.is_finite()
            || !is_finite3(self.target)
        {
            return;
        }
        let (sy, cy) = self.yaw.sin_cos();
        // Forward on XZ plane is (-sy, -cy); right on XZ plane is (cy, -sy).
        let nx = f64::from(self.target[0]) + f64::from(-sy) * f64::from(forward)
            + f64::from(cy) * f64::from(right);
        let ny = f64::from(self.target[1]) + f64::from(up);
        let nz = f64::from(self.target[2]) + f64::from(-cy) * f64::from(forward)
            - f64::from(sy) * f64::from(right);
        let dy = ny - f64::from(LOOK_Y);
        let r = nx.hypot(dy).hypot(nz);
        if !r.is_finite() {
            return;
        }
        let (tx, ty, tz) = if r > 2600.0 {
            let s = 2600.0 / r;
            (nx * s, f64::from(LOOK_Y) + dy * s, nz * s)
        } else {
            (nx, ny, nz)
        };
        let next = [tx as f32, ty as f32, tz as f32];
        if is_finite3(next) {
            self.target = next;
        }
    }

    pub fn distance_to(&self, p: [f32; 3]) -> f32 {
        let e = self.eye();
        if !is_finite3(p) || !is_finite3(e) {
            return 0.0;
        }
        let dx = f64::from(p[0]) - f64::from(e[0]);
        let dy = f64::from(p[1]) - f64::from(e[1]);
        let dz = f64::from(p[2]) - f64::from(e[2]);
        let d = dx.hypot(dy).hypot(dz) as f32;
        if d.is_finite() { d } else { f32::MAX }
    }

    pub fn reset(&mut self) {
        *self = Self::default();
    }
}

pub fn project_target(cam: &OrbitCamera, p: [f32; 3], w: f32, h: f32) -> Option<Projected> {
    let fly = FlyCamera {
        pos: cam.eye(),
        yaw: cam.yaw,
        pitch: -cam.pitch,
    };
    project_fly(&fly, p, w, h)
}

/// Clip a closed 3D polygon against the `OrbitCamera`'s near plane (`depth >= 18.0`)
/// using Sutherland–Hodgman clipping, then project to 2D screen coordinates.
/// Returns `(screen_points, avg_depth)` so close-up zoom never drops entire lots/rooms.
pub fn project_poly_target(
    cam: &OrbitCamera,
    pts3d: &[[f32; 3]],
    w: f32,
    h: f32,
) -> (Vec<[f32; 2]>, f32) {
    const NEAR: f32 = 18.0;
    if pts3d.len() < 3
        || !w.is_finite()
        || !h.is_finite()
        || w <= 0.0
        || h <= 0.0
        || !cam.yaw.is_finite()
        || !cam.pitch.is_finite()
        || !cam.dist.is_finite()
        || !is_finite3(cam.target)
    {
        return (Vec::new(), 0.0);
    }
    let eye = cam.eye();
    if !is_finite3(eye) {
        return (Vec::new(), 0.0);
    }
    let pitch = -cam.pitch;
    let to_cam = |p: [f32; 3]| -> [f32; 3] {
        let [rx, ry, rz] = rotate_y([p[0] - eye[0], p[1] - eye[1], p[2] - eye[2]], -cam.yaw);
        let [cx, cy, cz] = rotate_x([rx, ry, rz], -pitch);
        [cx, cy, -cz] // [cx, cy, forward_depth]
    };
    let focal = 0.95 * h;
    let w_pos = w.max(0.0);
    let h_pos = h.max(0.0);
    let clamp_lim = (w_pos.max(h_pos) * 4.0).max(4000.0);
    let x_max = (w_pos + clamp_lim).max(-clamp_lim);
    let y_max = (h_pos + clamp_lim).max(-clamp_lim);
    let to_screen = |[cx, cy, depth]: [f32; 3]| -> [f32; 2] {
        let scale = focal / depth.max(NEAR);
        [
            (w * 0.5 + cx * scale).clamp(-clamp_lim, x_max),
            (h * 0.5 - cy * scale).clamp(-clamp_lim, y_max),
        ]
    };

    let mut cam_pts: Vec<[f32; 3]> = Vec::with_capacity(pts3d.len());
    for &p in pts3d {
        if !is_finite3(p) {
            return (Vec::new(), 0.0);
        }
        let cp = to_cam(p);
        if !is_finite3(cp) {
            return (Vec::new(), 0.0);
        }
        cam_pts.push(cp);
    }
    let mut clipped: Vec<[f32; 3]> = Vec::with_capacity(cam_pts.len() + 2);
    let n = cam_pts.len();
    for i in 0..n {
        let a = cam_pts[i];
        let b = cam_pts[(i + 1) % n];
        let a_in = a[2] >= NEAR;
        let b_in = b[2] >= NEAR;
        if a_in {
            clipped.push(a);
        }
        if a_in != b_in {
            let denom = b[2] - a[2];
            if denom.is_finite() && denom.abs() > 1e-12 {
                let t = ((NEAR - a[2]) / denom).clamp(0.0, 1.0);
                let hit = [a[0] + t * (b[0] - a[0]), a[1] + t * (b[1] - a[1]), NEAR];
                if is_finite3(hit) {
                    clipped.push(hit);
                }
            }
        }
    }
    if clipped.len() < 3 {
        return (Vec::new(), 0.0);
    }
    let avg_depth =
        (clipped.iter().map(|p| f64::from(p[2])).sum::<f64>() / clipped.len() as f64) as f32;
    if !avg_depth.is_finite() {
        return (Vec::new(), 0.0);
    }
    let mut out = Vec::with_capacity(clipped.len());
    for cp in clipped {
        let sp = to_screen(cp);
        if !sp[0].is_finite() || !sp[1].is_finite() {
            return (Vec::new(), 0.0);
        }
        out.push(sp);
    }
    (out, avg_depth)
}
