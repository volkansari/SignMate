include!("src/icon.rs");

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=src/icon.rs");
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }
    let path = std::path::Path::new(&std::env::var("OUT_DIR").unwrap()).join("icon.ico");
    std::fs::write(&path, ico(&[16, 20, 24, 32, 48, 64])).unwrap();
    let mut res = winresource::WindowsResource::new();
    res.set_icon(path.to_str().unwrap());
    res.set("ProductName", "SignMate");
    res.set("FileDescription", "SignMate e-imza ajanı");
    res.compile().expect("Windows kaynakları derlenemedi");
}

/// 32 bit BMP girdili .ico
fn ico(sizes: &[usize]) -> Vec<u8> {
    let image = |&s: &usize| {
        let mut b = vec![];
        for v in [40u32, s as u32, 2 * s as u32, 1 | 32 << 16, 0, 0, 0, 0, 0, 0] {
            b.extend(v.to_le_bytes());
        }
        for row in rgba(s, false).chunks(s * 4).rev() {
            for p in row.chunks(4) {
                b.extend([p[2], p[1], p[0], p[3]]);
            }
        }
        b.resize(b.len() + s.div_ceil(32) * 4 * s, 0); // AND maskesi
        b
    };
    let images: Vec<Vec<u8>> = sizes.iter().map(image).collect();
    let mut out = vec![0, 0, 1, 0, sizes.len() as u8, 0];
    let mut off = 6 + 16 * sizes.len();
    for (s, img) in sizes.iter().zip(&images) {
        out.extend([*s as u8, *s as u8, 0, 0, 1, 0, 32, 0]);
        out.extend((img.len() as u32).to_le_bytes());
        out.extend((off as u32).to_le_bytes());
        off += img.len();
    }
    out.extend(images.concat());
    out
}
