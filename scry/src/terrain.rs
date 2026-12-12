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
type CachedFloor = (Arc<Terrain>, Camera, u32, u32, Arc<RenderImage>);
struct FloorPass {
    device: Device,
    queue: Queue,
    pipeline: RenderPipeline,
    last: Option<CachedFloor>,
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
        })
    }
    fn render(&self, t: &Terrain, c: Camera, width: u32, height: u32) -> Option<Arc<RenderImage>> {
        let d = &self.device;
        if width.max(height) > d.limits().max_texture_dimension_2d {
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
pub fn paint(window: &mut Window, bounds: Bounds<Pixels>, terrain: &Arc<Terrain>, camera: Camera) {
    thread_local! {static GPU:RefCell<Option<FloorPass>>=RefCell::new(futures_lite::future::block_on(FloorPass::new()));}
    GPU.with_borrow_mut(|gpu| {
        let Some(gpu) = gpu else { return };
        let w = f32::from(bounds.size.width).max(1.) as u32;
        let h = f32::from(bounds.size.height).max(1.) as u32;
        if !gpu.last.as_ref().is_some_and(|(t, c, x, y, _)| {
            Arc::ptr_eq(t, terrain) && *c == camera && *x == w && *y == h
        }) {
            if let Some((_, _, _, _, old)) = gpu.last.take() {
                let _ = window.drop_image(old);
            }
            if let Some(img) = gpu.render(terrain, camera, w, h) {
                gpu.last = Some((terrain.clone(), camera, w, h, img));
            }
        }
        if let Some((_, _, _, _, img)) = &gpu.last {
            let _ = window.paint_image(bounds, bounds, Default::default(), img.clone(), 0, false);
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
