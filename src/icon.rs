// Uygulama simgesi: kodla çizilir, böylece tepsi/pencere/.exe aynı kaynağı kullanır.
// build.rs de bu dosyayı `include!` eder; bağımlılık eklemeyin.

/// `size`×`size` RGBA. `error` sağ alta kırmızı nokta ekler.
pub fn rgba(size: usize, error: bool) -> Vec<u8> {
    const SS: usize = 4;
    // İmza çizgisi (0..1 uzayında) ve altındaki imza satırı
    const PEN: [(f32, f32); 5] =
        [(0.22, 0.56), (0.36, 0.30), (0.43, 0.60), (0.58, 0.42), (0.78, 0.30)];
    const LINE: [(f32, f32); 2] = [(0.22, 0.74), (0.78, 0.74)];
    let seg = |p: (f32, f32), a: (f32, f32), b: (f32, f32)| {
        let (dx, dy) = (b.0 - a.0, b.1 - a.1);
        let t = (((p.0 - a.0) * dx + (p.1 - a.1) * dy) / (dx * dx + dy * dy)).clamp(0.0, 1.0);
        (p.0 - a.0 - t * dx).hypot(p.1 - a.1 - t * dy)
    };
    let sample = |x: f32, y: f32| -> [f32; 4] {
        if error && (x - 0.79).hypot(y - 0.79) < 0.2 {
            return [220.0, 38.0, 38.0, 1.0];
        }
        let r = 0.22;
        let q = |v: f32| ((v - 0.5).abs() - 0.5 + r).max(0.0);
        if q(x).hypot(q(y)) > r {
            return [0.0; 4];
        }
        let pen = PEN.windows(2).any(|w| seg((x, y), w[0], w[1]) < 0.05);
        if pen || seg((x, y), LINE[0], LINE[1]) < 0.035 {
            [255.0, 255.0, 255.0, 1.0]
        } else {
            [15.0, 98.0, 196.0, 1.0]
        }
    };
    let mut out = Vec::with_capacity(size * size * 4);
    for py in 0..size {
        for px in 0..size {
            let mut acc = [0.0f32; 4];
            for i in 0..SS * SS {
                let f = |p: usize, s: usize| (p as f32 + (s as f32 + 0.5) / SS as f32) / size as f32;
                let c = sample(f(px, i % SS), f(py, i / SS));
                for k in 0..3 {
                    acc[k] += c[k] * c[3];
                }
                acc[3] += c[3];
            }
            let a = acc[3].max(1e-6);
            out.extend([acc[0] / a, acc[1] / a, acc[2] / a].map(|v| v as u8));
            out.push((acc[3] / (SS * SS) as f32 * 255.0) as u8);
        }
    }
    out
}
