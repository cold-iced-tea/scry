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
        self.yaw += dyaw;
        self.pitch = (self.pitch + dpitch).clamp(0.10, 1.35);
    }

    pub fn zoom(&mut self, d: f32) {
        self.dist = (self.dist + d).clamp(800.0, 6200.0);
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
    let [x, y, depth] = rotate_x(rotate_y([px, py - LOOK_Y, pz], cam.yaw), cam.pitch);
    let distance = (cam.dist + depth).max(NEAR_CLIP);
    let scale = 1.1 * h / distance;
    Projected {
        x: w / 2.0 + x * scale,
        y: h / 2.0 - y * scale,
        scale,
        depth,
    }
}

/// Project a 3D polyline while clipping every segment against the camera near plane
/// (`cam.dist + depth >= NEAR_CLIP`) before perspective division so behind-camera
/// control points never explode rays across the viewport.
pub fn project_polyline_clipped(
    cam: &Camera,
    pts3d: &[[f32; 3]],
    w: f32,
    h: f32,
) -> (Vec<[f32; 2]>, f32) {
    if pts3d.is_empty() {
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

    let mut out = Vec::with_capacity(pts3d.len());
    let mut depth_sum = 0.0_f32;
    let mut count = 0usize;

    let mut prev = to_cam(pts3d[0]);
    if prev[2] >= NEAR_CLIP {
        out.push(to_screen(prev));
        depth_sum += prev[2] - cam.dist;
        count += 1;
    }
    for &p in &pts3d[1..] {
        let curr = to_cam(p);
        let prev_in = prev[2] >= NEAR_CLIP;
        let curr_in = curr[2] >= NEAR_CLIP;
        if prev_in && curr_in {
            out.push(to_screen(curr));
            depth_sum += curr[2] - cam.dist;
            count += 1;
        } else if prev_in != curr_in {
            let t = (NEAR_CLIP - prev[2]) / (curr[2] - prev[2]);
            let hit = [
                prev[0] + t * (curr[0] - prev[0]),
                prev[1] + t * (curr[1] - prev[1]),
                NEAR_CLIP,
            ];
            out.push(to_screen(hit));
            depth_sum += NEAR_CLIP - cam.dist;
            count += 1;
            if curr_in {
                out.push(to_screen(curr));
                depth_sum += curr[2] - cam.dist;
                count += 1;
            }
        }
        prev = curr;
    }
    let avg_depth = if count > 0 {
        depth_sum / count as f32
    } else {
        0.0
    };
    (out, avg_depth)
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
        self.yaw += dyaw;
        self.pitch = (self.pitch + dpitch).clamp(-1.35, 1.35);
    }

    pub fn move_local(&mut self, forward: f32, right: f32, up: f32) {
        let f = self.forward();
        let r = self.right();
        self.pos[0] += f[0] * forward + r[0] * right;
        self.pos[1] += f[1] * forward + up;
        self.pos[2] += f[2] * forward + r[2] * right;
    }

    pub fn distance_to(&self, p: [f32; 3]) -> f32 {
        let dx = p[0] - self.pos[0];
        let dy = p[1] - self.pos[1];
        let dz = p[2] - self.pos[2];
        (dx * dx + dy * dy + dz * dz).sqrt()
    }

    pub fn reset(&mut self) {
        *self = Self::default();
    }
}

/// Project a 3D world point through a first-person `FlyCamera`.
/// Returns `None` if behind the camera's near plane.
pub fn project_fly(cam: &FlyCamera, p: [f32; 3], w: f32, h: f32) -> Option<Projected> {
    let dx = p[0] - cam.pos[0];
    let dy = p[1] - cam.pos[1];
    let dz = p[2] - cam.pos[2];
    // Rotate world delta into camera space (-yaw around Y, then -pitch around X).
    let [rx, ry, rz] = rotate_y([dx, dy, dz], -cam.yaw);
    let [cx, cy, cz] = rotate_x([rx, ry, rz], -cam.pitch);
    // Camera looks down -Z, so forward distance is -cz.
    let depth = -cz;
    if depth <= 45.0 {
        return None;
    }
    let focal = 0.95 * h;
    let scale = focal / depth;
    Some(Projected {
        x: w * 0.5 + cx * scale,
        y: h * 0.5 - cy * scale,
        scale,
        depth,
    })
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
        self.yaw += dyaw;
        self.pitch = (self.pitch + dpitch).clamp(-1.45, 1.45);
    }

    /// Logarithmic POI zoom: step proportional to current distance (Mackinlay et al. 1990).
    pub fn zoom_log(&mut self, factor: f32) {
        self.dist = (self.dist * factor).clamp(140.0, 5600.0);
    }

    /// Camera-relative horizontal/vertical pan with soft bounding-sphere tether (`2.5x`).
    pub fn pan_local(&mut self, forward: f32, right: f32, up: f32) {
        let (sy, cy) = self.yaw.sin_cos();
        // Forward on XZ plane is (-sy, -cy); right on XZ plane is (cy, -sy).
        self.target[0] += -sy * forward + cy * right;
        self.target[1] += up;
        self.target[2] += -cy * forward - sy * right;
        // Soft bounding sphere tether so user never gets lost in empty void.
        let r = (self.target[0].powi(2) + (self.target[1] - LOOK_Y).powi(2) + self.target[2].powi(2))
            .sqrt();
        if r > 2600.0 {
            let s = 2600.0 / r;
            self.target[0] *= s;
            self.target[1] = LOOK_Y + (self.target[1] - LOOK_Y) * s;
            self.target[2] *= s;
        }
    }

    pub fn distance_to(&self, p: [f32; 3]) -> f32 {
        let e = self.eye();
        ((p[0] - e[0]).powi(2) + (p[1] - e[1]).powi(2) + (p[2] - e[2]).powi(2)).sqrt()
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
    if pts3d.len() < 3 {
        return (Vec::new(), 0.0);
    }
    let eye = cam.eye();
    let pitch = -cam.pitch;
    let to_cam = |p: [f32; 3]| -> [f32; 3] {
        let [rx, ry, rz] = rotate_y([p[0] - eye[0], p[1] - eye[1], p[2] - eye[2]], -cam.yaw);
        let [cx, cy, cz] = rotate_x([rx, ry, rz], -pitch);
        [cx, cy, -cz] // [cx, cy, forward_depth]
    };
    let focal = 0.95 * h;
    let clamp_lim = (w.max(h) * 4.0).max(4000.0);
    let to_screen = |[cx, cy, depth]: [f32; 3]| -> [f32; 2] {
        let scale = focal / depth.max(NEAR);
        [
            (w * 0.5 + cx * scale).clamp(-clamp_lim, w + clamp_lim),
            (h * 0.5 - cy * scale).clamp(-clamp_lim, h + clamp_lim),
        ]
    };

    let cam_pts: Vec<[f32; 3]> = pts3d.iter().map(|&p| to_cam(p)).collect();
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
            let t = (NEAR - a[2]) / (b[2] - a[2]);
            clipped.push([a[0] + t * (b[0] - a[0]), a[1] + t * (b[1] - a[1]), NEAR]);
        }
    }
    if clipped.len() < 3 {
        return (Vec::new(), 0.0);
    }
    let avg_depth = clipped.iter().map(|p| p[2]).sum::<f32>() / clipped.len() as f32;
    let out = clipped.into_iter().map(to_screen).collect();
    (out, avg_depth)
}
