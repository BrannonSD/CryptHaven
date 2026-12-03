//! The browser gallery, compiled into the binary (no files to ship beside it).

use crate::util::sha256_hex;
use std::collections::HashMap;

macro_rules! web {
    ($path:literal) => {
        include_bytes!(concat!(env!("CARGO_MANIFEST_DIR"), "/../web/", $path)).as_slice()
    };
}

pub struct Asset {
    pub body: &'static [u8],
    pub content_type: &'static str,
    pub etag: String,
}

pub struct Assets {
    pub page: Vec<u8>,
    files: HashMap<&'static str, Asset>,
}

impl Assets {
    pub fn new(version: &str) -> Self {
        let html = String::from_utf8_lossy(web!("app.html"))
            .replace("<!--ICONS-->", &String::from_utf8_lossy(web!("icons.svg")))
            .replace("{{VERSION}}", version);
        let table: [(&'static str, &'static [u8], &'static str); 11] = [
            ("/assets/app.css", web!("assets/app.css"), "text/css; charset=utf-8"),
            ("/assets/app.js", web!("assets/app.js"), "text/javascript; charset=utf-8"),
            ("/assets/vault.js", web!("assets/vault.js"), "text/javascript; charset=utf-8"),
            ("/assets/kdf-worker.js", web!("assets/kdf-worker.js"), "text/javascript; charset=utf-8"),
            ("/assets/argon2.js", web!("assets/argon2.js"), "text/javascript; charset=utf-8"),
            ("/assets/theme.js", web!("assets/theme.js"), "text/javascript; charset=utf-8"),
            ("/assets/favicon.svg", web!("assets/favicon.svg"), "image/svg+xml"),
            ("/assets/icon-180.png", web!("assets/icon-180.png"), "image/png"),
            ("/assets/icon-512.png", web!("assets/icon-512.png"), "image/png"),
            ("/assets/manifest.webmanifest", web!("assets/manifest.webmanifest"), "application/manifest+json"),
            ("/favicon.ico", web!("assets/icon-180.png"), "image/png"),
        ];
        let files = table
            .into_iter()
            .map(|(path, body, content_type)| {
                (path, Asset { body, content_type, etag: format!("\"{}\"", &sha256_hex(body)[..32]) })
            })
            .collect();
        Assets { page: html.into_bytes(), files }
    }

    pub fn get(&self, path: &str) -> Option<&Asset> {
        self.files.get(path)
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn page_is_assembled() {
        let a = super::Assets::new("v-test");
        let page = String::from_utf8(a.page.clone()).unwrap();
        assert!(!page.contains("<!--ICONS-->") && !page.contains("{{VERSION}}"));
        assert!(page.contains("v-test") && page.contains("<symbol"));
        assert!(a.get("/assets/app.js").is_some() && a.get("/nope").is_none());
    }
}
