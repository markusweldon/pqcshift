use md5::Md5;

fn digest(data: &[u8]) -> Vec<u8> {
    Md5::digest(data).to_vec()
}
