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

pub fn project(cam: &Camera, [px, py, pz]: [f32; 3], w: f32, h: f32) -> Projected {
    let [x, y, depth] = rotate_x(rotate_y([px, py - LOOK_Y, pz], cam.yaw), cam.pitch);
    let distance = cam.dist + depth;
    let scale = if distance > 50.0 {
        1.1 * h / distance
    } else {
        0.0
    };
    Projected {
        x: w / 2.0 + x * scale,
        y: h / 2.0 - y * scale,
        scale,
        depth,
    }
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
