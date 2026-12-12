//! GPUI-pre on Linux accepts RenderImage, but has no external texture handle.
//! Keep the pipeline and last readback alive across animation frames.
use gpui::{Bounds, Pixels, RenderImage, Window};
use scry_core::{
    terrain::{point, SIZE},
    Camera, Terrain, LOOK_Y, PLAIN_Y,
};
use std::{cell::RefCell, sync::Arc};
use wgpu::{util::DeviceExt, *};

const FORMAT: TextureFormat = TextureFormat::Bgra8UnormSrgb;
/// Inputs of the last render attempt and its result. `None` records a failed attempt, so a
/// render that cannot succeed (no active cells, a device error, a 2 s readback timeout) is
/// tried once per change of inputs rather than once per animation frame.
type CachedFloor = (Arc<Terrain>, Camera, u32, u32, Option<Arc<RenderImage>>);
struct FloorPass {
    device: Device,
    queue: Queue,
    pipeline: RenderPipeline,
    last: Option<CachedFloor>,
    /// Render attempts so far.
    renders: u32,
}
impl FloorPass {
    async fn new() -> Option<Self> {
        let instance = Instance::new(InstanceDescriptor::new_without_display_handle());
        let adapter = instance.request_adapter(&Default::default()).await.ok()?;
        let (device, queue) = adapter.request_device(&Default::default()).await.ok()?;
        let module = device.create_shader_module(include_wgsl!("terrain.wgsl"));
        let pipeline = device.create_render_pipeline(&RenderPipelineDescriptor {
            label: Some("Hodge floor"),
            layout: None,
            vertex: VertexState {
                module: &module,
                entry_point: None,
                compilation_options: Default::default(),
                buffers: &[Some(VertexBufferLayout {
                    array_stride: 44,
                    step_mode: VertexStepMode::Vertex,
                    attributes: &vertex_attr_array![0=>Float32x4,1=>Float32x3,2=>Float32x4],
                })],
            },
            fragment: Some(FragmentState {
                module: &module,
                entry_point: None,
                compilation_options: Default::default(),
                targets: &[Some(FORMAT.into())],
            }),
            primitive: Default::default(),
            multisample: Default::default(),
            multiview_mask: None,
            cache: None,
            depth_stencil: Some(DepthStencilState {
                format: TextureFormat::Depth32Float,
                depth_write_enabled: Some(true),
                depth_compare: Some(CompareFunction::Greater),
                stencil: Default::default(),
                bias: Default::default(),
            }),
        });
        Some(Self {
            device,
            queue,
            pipeline,
            last: None,
            renders: 0,
        })
    }
    fn render(&self, t: &Terrain, c: Camera, width: u32, height: u32) -> Option<Arc<RenderImage>> {
        let d = &self.device;
        if width.max(height) > d.limits().max_texture_dimension_2d || width.min(height) == 0 {
            return None;
        }
        let vertices: Vec<_> = t
            .cells
            .iter()
            .enumerate()
            .map(|(i, s)| {
                let [x, z] = point(i);
                [
                    x,
                    PLAIN_Y - LOOK_Y,
                    z,
                    s.height,
                    s.height,
                    s.basin_fate_entropy,
                    s.spin,
                    c.yaw,
                    c.pitch,
                    c.dist,
                    height as f32 / width as f32,
                ]
            })
            .collect();
        let mut indices = Vec::new();
        for i in 0..SIZE * (SIZE - 1) {
            if i % SIZE == SIZE - 1 {
                continue;
            }
            let j = i + SIZE;
            for face in [[i, i + 1, j], [j, i + 1, j + 1]] {
                if face.iter().all(|&k| t.cells[k].active) {
                    indices.extend(face.map(|k| k as u16))
                }
            }
        }
        let buf = |contents, usage| {
            d.create_buffer_init(&util::BufferInitDescriptor {
                label: None,
                contents,
                usage,
            })
        };
        let vb = buf(bytemuck::cast_slice(&vertices), BufferUsages::VERTEX);
        let ib = buf(bytemuck::cast_slice(&indices), BufferUsages::INDEX);
        let size = Extent3d {
            width,
            height,
            depth_or_array_layers: 1,
        };
        let texture = |format| {
            d.create_texture(&TextureDescriptor {
                label: None,
                size,
                mip_level_count: 1,
                sample_count: 1,
                dimension: TextureDimension::D2,
                format,
                usage: TextureUsages::RENDER_ATTACHMENT | TextureUsages::COPY_SRC,
                view_formats: &[],
            })
        };
        let color = texture(FORMAT);
        let depth = texture(TextureFormat::Depth32Float);
        let mut encoder = d.create_command_encoder(&Default::default());
        if !indices.is_empty() {
            let mut pass = encoder.begin_render_pass(&RenderPassDescriptor {
                color_attachments: &[Some(RenderPassColorAttachment {
                    view: &color.create_view(&Default::default()),
                    depth_slice: None,
                    resolve_target: None,
                    ops: Operations {
                        load: LoadOp::Clear(Color::TRANSPARENT),
                        store: StoreOp::Store,
                    },
                })],
                depth_stencil_attachment: Some(RenderPassDepthStencilAttachment {
                    view: &depth.create_view(&Default::default()),
                    depth_ops: Some(Operations {
                        load: LoadOp::Clear(0.),
                        store: StoreOp::Discard,
                    }),
                    stencil_ops: None,
                }),
                ..Default::default()
            });
            pass.set_pipeline(&self.pipeline);
            pass.set_vertex_buffer(0, vb.slice(..));
            pass.set_index_buffer(ib.slice(..), IndexFormat::Uint16);
            pass.draw_indexed(0..indices.len() as u32, 0, 0..1);
        } else {
            return None;
        }
        let pitch = (width * 4).next_multiple_of(COPY_BYTES_PER_ROW_ALIGNMENT);
        let read = d.create_buffer(&BufferDescriptor {
            label: None,
            size: pitch as u64 * height as u64,
            usage: BufferUsages::COPY_DST | BufferUsages::MAP_READ,
            mapped_at_creation: false,
        });
        encoder.copy_texture_to_buffer(
            color.as_image_copy(),
            TexelCopyBufferInfo {
                buffer: &read,
                layout: TexelCopyBufferLayout {
                    offset: 0,
                    bytes_per_row: Some(pitch),
                    rows_per_image: Some(height),
                },
            },
            size,
        );
        let index = self.queue.submit([encoder.finish()]);
        let (tx, rx) = std::sync::mpsc::channel();
        read.slice(..).map_async(MapMode::Read, move |r| {
            let _ = tx.send(r);
        });
        d.poll(PollType::Wait {
            submission_index: Some(index),
            timeout: Some(std::time::Duration::from_secs(2)),
        })
        .ok()?;
        rx.try_recv().ok()?.ok()?;
        let pixels = read.slice(..).get_mapped_range().ok()?;
        let data = pixels
            .chunks_exact(pitch as usize)
            .flat_map(|row| row[..width as usize * 4].iter().copied())
            .collect();
        let frame = image::Frame::new(image::RgbaImage::from_raw(width, height, data)?);
        Some(Arc::new(RenderImage::new([frame])))
    }
}
impl FloorPass {
    /// The floor image for these inputs and, when the inputs changed, the image it replaces
    /// (the caller must release that one from the window's atlas).
    ///
    /// The cache holds its own `Arc` of the terrain, so pointer identity cannot be confused by
    /// a new terrain allocated at a freed address. A window larger than the device's texture
    /// limit is rendered at the limit, both sides scaled alike, and stretched by the caller.
    fn frame(
        &mut self,
        terrain: &Arc<Terrain>,
        camera: Camera,
        w: u32,
        h: u32,
    ) -> (Option<Arc<RenderImage>>, Option<Arc<RenderImage>>) {
        let limit = self.device.limits().max_texture_dimension_2d;
        let (w, h) = (w.max(1), h.max(1));
        let (w, h) = if w.max(h) > limit {
            let k = limit as f64 / w.max(h) as f64;
            (((w as f64 * k) as u32).clamp(1, limit), ((h as f64 * k) as u32).clamp(1, limit))
        } else {
            (w, h)
        };
        // Bit comparison: a NaN camera equals itself and does not force a render every frame.
        let bits = |c: &Camera| [c.yaw.to_bits(), c.pitch.to_bits(), c.dist.to_bits()];
        let fresh = self.last.as_ref().is_some_and(|(t, c, x, y, _)| {
            Arc::ptr_eq(t, terrain) && bits(c) == bits(&camera) && *x == w && *y == h
        });
        let mut dropped = None;
        if !fresh {
            dropped = self.last.take().and_then(|last| last.4);
            self.renders += 1;
            let image = self.render(terrain, camera, w, h);
            self.last = Some((terrain.clone(), camera, w, h, image));
        }
        (self.last.as_ref().and_then(|last| last.4.clone()), dropped)
    }
}
pub fn paint(window: &mut Window, bounds: Bounds<Pixels>, terrain: &Arc<Terrain>, camera: Camera) {
    thread_local! {static GPU:RefCell<Option<FloorPass>>=RefCell::new(futures_lite::future::block_on(FloorPass::new()));}
    GPU.with_borrow_mut(|gpu| {
        let Some(gpu) = gpu else { return };
        // `as u32` saturates: NaN becomes 0 and is raised to 1, infinity is clamped in `frame`.
        let w = f32::from(bounds.size.width) as u32;
        let h = f32::from(bounds.size.height) as u32;
        let (image, dropped) = gpu.frame(terrain, camera, w, h);
        if let Some(old) = dropped {
            let _ = window.drop_image(old);
        }
        if let Some(img) = image {
            let _ = window.paint_image(bounds, bounds, Default::default(), img, 0, false);
        }
    })
}

#[test]
fn offscreen_floor_has_coverage() {
    let Some(pass) = futures_lite::future::block_on(FloorPass::new()) else {
        eprintln!("No wgpu adapter available");
        return;
    };
    let t = Terrain::compute(&scry_core::demo_constellation_ensemble());
    let image = pass.render(&t, Camera::default(), 641, 480).unwrap();
    assert!(image
        .as_bytes(0)
        .unwrap()
        .chunks_exact(4)
        .any(|p| p[3] != 0));
}

#[cfg(test)]
fn pass() -> Option<FloorPass> {
    let pass = futures_lite::future::block_on(FloorPass::new());
    if pass.is_none() {
        eprintln!("No wgpu adapter available");
    }
    pass
}

/// Readback rows are padded to 256 bytes; every width must come back unpadded and whole.
#[test]
fn readback_strips_row_padding_at_every_width() {
    let Some(pass) = pass() else { return };
    let t = Terrain::compute(&scry_core::demo_constellation_ensemble());
    for (w, h) in [(1, 1), (1, 7), (63, 5), (64, 5), (65, 5), (127, 3), (641, 2), (1000, 1), (1919, 2)] {
        let image = pass.render(&t, Camera::default(), w, h).unwrap();
        let size = image.size(0);
        assert_eq!((size.width.0 as u32, size.height.0 as u32), (w, h));
        assert_eq!(image.as_bytes(0).unwrap().len(), (w * h * 4) as usize, "{w}x{h}");
    }
    assert!(pass.render(&t, Camera::default(), 0, 4).is_none());
    assert!(pass.render(&t, Camera::default(), 4, 0).is_none());
}

#[test]
fn the_cache_follows_terrain_camera_and_size_and_remembers_failures() {
    let Some(mut pass) = pass() else { return };
    let cam = Camera::default();
    let a = Arc::new(Terrain::compute(&scry_core::demo_constellation_ensemble()));
    let (first, dropped) = pass.frame(&a, cam, 320, 200);
    let first = first.unwrap();
    assert!(dropped.is_none());
    // Same inputs: the same image, no new render.
    let (again, dropped) = pass.frame(&a, cam, 320, 200);
    assert!(Arc::ptr_eq(&first, &again.unwrap()) && dropped.is_none());
    assert_eq!(pass.renders, 1);
    // A different ensemble (new terrain), camera, or size each render once and hand back the
    // image they replace. An equal terrain in a new allocation still counts as new.
    let b = Arc::new(Terrain::compute(&scry_core::demo_constellation_ensemble()[..1]));
    let turned = Camera { yaw: cam.yaw + 0.1, ..cam };
    let mut previous = first;
    for (n, (t, c, w, h)) in [(&b, cam, 320, 200), (&b, turned, 320, 200), (&b, turned, 321, 200), (&a, turned, 321, 200)]
        .into_iter()
        .enumerate()
    {
        let (image, dropped) = pass.frame(t, c, w, h);
        let image = image.unwrap();
        assert!(Arc::ptr_eq(&dropped.unwrap(), &previous), "step {n}");
        assert!(!Arc::ptr_eq(&image, &previous));
        assert_eq!(pass.renders, n as u32 + 2);
        assert!(pass.frame(t, c, w, h).1.is_none());
        previous = image;
    }
    // A zero-size window is one pixel; a NaN camera is cached like any other.
    assert!(pass.frame(&a, cam, 0, 0).0.is_some());
    let nan = Camera { yaw: f32::NAN, ..cam };
    let before = pass.renders;
    for _ in 0..3 {
        pass.frame(&a, nan, 64, 64);
    }
    assert_eq!(pass.renders, before + 1);
    // An oversized window renders at the device limit instead of failing validation.
    let limit = pass.device.limits().max_texture_dimension_2d;
    let (image, _) = pass.frame(&a, cam, u32::MAX, 3);
    let size = image.unwrap().size(0);
    assert!(size.width.0 as u32 == limit && size.height.0 >= 1);
    // A terrain with nothing to draw fails once, not once per frame, and shows nothing stale.
    let mut empty = (*a).clone();
    for cell in &mut empty.cells {
        cell.active = false;
    }
    let empty = Arc::new(empty);
    let before = pass.renders;
    for _ in 0..4 {
        let (image, _) = pass.frame(&empty, cam, 64, 64);
        assert!(image.is_none());
    }
    assert_eq!(pass.renders, before + 1);
    assert!(pass.frame(&a, cam, 64, 64).0.is_some(), "recovers when the inputs change");
}
