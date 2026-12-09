use windows::Win32::Foundation::NO_ERROR;
use windows::Win32::Security::Cryptography::{
    CERT_CONTEXT, CERT_NAME_ISSUER_FLAG, CERT_NAME_SIMPLE_DISPLAY_TYPE, CERT_OPEN_STORE_FLAGS,
    CERT_SHA1_HASH_PROP_ID, CERT_SHA256_HASH_PROP_ID, CERT_STORE_OPEN_EXISTING_FLAG,
    CERT_STORE_PROV_SYSTEM_W, CERT_STORE_READONLY_FLAG, CERT_SYSTEM_STORE_CURRENT_USER,
    CERT_SYSTEM_STORE_LOCAL_MACHINE, CertCloseStore, CertCompareCertificateName,
    CertCreateCTLContext, CertEnumCertificatesInStore, CertFindExtension, CertFreeCTLContext,
    CertFreeCertificateContext, CertGetCertificateContextProperty, CertGetNameStringW,
    CertOpenStore, HCERTSTORE, PKCS_7_ASN_ENCODING, X509_ASN_ENCODING, szOID_NAME_CONSTRAINTS,
};
use windows::Win32::System::Registry::{HKEY_LOCAL_MACHINE, RRF_RT_REG_BINARY, RegGetValueW};
use windows::core::{HSTRING, w};

use crate::trust::{
    ANCHOR_STORES, DISALLOWED_STORE, MAX_ANCHORS, TrustAnchor, TrustInventory, filetime_to_unix,
    hex,
};

const GROUP_POLICY: u32 = 0x0008_0000;
const ENTERPRISE: u32 = 0x0009_0000;
const MAX_CTL_BYTES: u32 = 8 << 20;
const MAX_CTL_ENTRIES: usize = 16_384;

const LOCATIONS: [(&str, u32); 4] = [
    ("local_machine", CERT_SYSTEM_STORE_LOCAL_MACHINE),
    ("current_user", CERT_SYSTEM_STORE_CURRENT_USER),
    ("group_policy", GROUP_POLICY),
    ("enterprise", ENTERPRISE),
];

fn property(context: *const CERT_CONTEXT, id: u32) -> Option<Vec<u8>> {
    let mut size: u32 = 0;
    unsafe { CertGetCertificateContextProperty(context, id, None, &raw mut size) }.ok()?;
    let mut buffer = vec![0u8; usize::try_from(size).ok()?];
    unsafe {
        CertGetCertificateContextProperty(
            context,
            id,
            Some(buffer.as_mut_ptr().cast()),
            &raw mut size,
        )
    }
    .ok()?;
    buffer.truncate(usize::try_from(size).ok()?);
    Some(buffer)
}

fn name(context: *const CERT_CONTEXT, flags: u32) -> String {
    let mut buffer = vec![0u16; 512];
    let written = unsafe {
        CertGetNameStringW(
            context,
            CERT_NAME_SIMPLE_DISPLAY_TYPE,
            flags,
            None,
            Some(&mut buffer),
        )
    };
    let length = usize::try_from(written)
        .unwrap_or(0)
        .saturating_sub(1)
        .min(buffer.len());
    String::from_utf16_lossy(&buffer[..length])
}

fn anchor(location: &str, store: &str, context: *const CERT_CONTEXT) -> Option<TrustAnchor> {
    let certificate = unsafe { context.as_ref() }?;
    let info = unsafe { certificate.pCertInfo.as_ref() }?;
    let extensions = if info.rgExtension.is_null() || info.cExtension == 0 {
        &[][..]
    } else {
        unsafe {
            core::slice::from_raw_parts(info.rgExtension, usize::try_from(info.cExtension).ok()?)
        }
    };
    let name_constrained =
        !unsafe { CertFindExtension(szOID_NAME_CONSTRAINTS, extensions) }.is_null();
    let encoding = X509_ASN_ENCODING | PKCS_7_ASN_ENCODING;
    let self_issued = unsafe {
        CertCompareCertificateName(encoding, &raw const info.Issuer, &raw const info.Subject)
    }
    .as_bool();
    Some(TrustAnchor {
        location: location.to_owned(),
        store: store.to_owned(),
        sha1: hex(&property(context, CERT_SHA1_HASH_PROP_ID)?),
        sha256: hex(&property(context, CERT_SHA256_HASH_PROP_ID).unwrap_or_default()),
        subject: name(context, 0),
        issuer: name(context, CERT_NAME_ISSUER_FLAG),
        not_before_unix: filetime_to_unix(
            info.NotBefore.dwLowDateTime,
            info.NotBefore.dwHighDateTime,
        ),
        not_after_unix: filetime_to_unix(info.NotAfter.dwLowDateTime, info.NotAfter.dwHighDateTime),
        self_issued,
        name_constrained,
    })
}

fn open(location: u32, store: &str) -> windows::core::Result<HCERTSTORE> {
    let name = HSTRING::from(store);
    unsafe {
        CertOpenStore(
            CERT_STORE_PROV_SYSTEM_W,
            X509_ASN_ENCODING | PKCS_7_ASN_ENCODING,
            None,
            CERT_OPEN_STORE_FLAGS(location)
                | CERT_STORE_READONLY_FLAG
                | CERT_STORE_OPEN_EXISTING_FLAG,
            Some(name.as_ptr().cast()),
        )
    }
}

fn microsoft_roots() -> Result<Vec<String>, String> {
    let subkey = w!(r"SOFTWARE\Microsoft\SystemCertificates\AuthRoot\AutoUpdate");
    let value = w!("EncodedCtl");
    let mut size: u32 = 0;
    let status = unsafe {
        RegGetValueW(
            HKEY_LOCAL_MACHINE,
            subkey,
            value,
            RRF_RT_REG_BINARY,
            None,
            None,
            Some(&raw mut size),
        )
    };
    if status != NO_ERROR {
        return Err(format!(
            "the cached Microsoft root list could not be read (error {})",
            status.0
        ));
    }
    if size == 0 || size > MAX_CTL_BYTES {
        return Err(format!(
            "the cached Microsoft root list has an unexpected size of {size} bytes"
        ));
    }
    let mut data = vec![0u8; usize::try_from(size).map_err(|error| error.to_string())?];
    let status = unsafe {
        RegGetValueW(
            HKEY_LOCAL_MACHINE,
            subkey,
            value,
            RRF_RT_REG_BINARY,
            None,
            Some(data.as_mut_ptr().cast()),
            Some(&raw mut size),
        )
    };
    if status != NO_ERROR {
        return Err(format!(
            "the cached Microsoft root list could not be read (error {})",
            status.0
        ));
    }
    data.truncate(usize::try_from(size).map_err(|error| error.to_string())?);
    let encoding = (X509_ASN_ENCODING | PKCS_7_ASN_ENCODING).0;
    let context = unsafe { CertCreateCTLContext(encoding, &data) };
    let Some(ctl) = (unsafe { context.as_ref() }) else {
        return Err("the cached Microsoft root list is not a certificate trust list".to_owned());
    };
    let mut roots = Vec::new();
    if let Some(info) = unsafe { ctl.pCtlInfo.as_ref() }
        && !info.rgCTLEntry.is_null()
    {
        let count = usize::try_from(info.cCTLEntry)
            .unwrap_or(0)
            .min(MAX_CTL_ENTRIES);
        let entries = unsafe { core::slice::from_raw_parts(info.rgCTLEntry, count) };
        for entry in entries {
            let blob = &entry.SubjectIdentifier;
            if blob.pbData.is_null() || blob.cbData == 0 || blob.cbData > 64 {
                continue;
            }
            let bytes = unsafe {
                core::slice::from_raw_parts(blob.pbData, usize::try_from(blob.cbData).unwrap_or(0))
            };
            roots.push(hex(bytes));
        }
    }
    let _ = unsafe { CertFreeCTLContext(Some(context)) };
    roots.sort();
    roots.dedup();
    Ok(roots)
}

pub fn inventory() -> TrustInventory {
    let mut result = TrustInventory::default();
    for (location, flag) in LOCATIONS {
        for store in ANCHOR_STORES.into_iter().chain([DISALLOWED_STORE]) {
            let handle = match open(flag, store) {
                Ok(handle) => handle,
                Err(error) => {
                    let code = error.code().0;
                    if code != -2_147_024_894 {
                        result
                            .errors
                            .push(format!("{location} {store}: error {code:#x}"));
                    }
                    continue;
                }
            };
            let mut previous: *mut CERT_CONTEXT = core::ptr::null_mut();
            let mut stopped_early = false;
            loop {
                let next = unsafe {
                    CertEnumCertificatesInStore(
                        handle,
                        (!previous.is_null()).then_some(previous.cast_const()),
                    )
                };
                if next.is_null() {
                    break;
                }
                previous = next;
                if result.anchors.len() >= MAX_ANCHORS {
                    result.errors.push(format!(
                        "more than {MAX_ANCHORS} anchors; the rest were not read"
                    ));
                    stopped_early = true;
                    break;
                }
                if let Some(found) = anchor(location, store, next) {
                    result.anchors.push(found);
                }
            }
            if stopped_early {
                let _ = unsafe { CertFreeCertificateContext(Some(previous.cast_const())) };
            }
            let _ = unsafe { CertCloseStore(Some(handle), 0) };
        }
    }
    let (disallowed, anchors): (Vec<TrustAnchor>, Vec<TrustAnchor>) = result
        .anchors
        .drain(..)
        .partition(|anchor| anchor.store == DISALLOWED_STORE);
    result.anchors = anchors;
    result.disallowed = disallowed.into_iter().map(|anchor| anchor.sha1).collect();
    result.disallowed.sort();
    result.disallowed.dedup();
    result.anchors.sort();
    match microsoft_roots() {
        Ok(roots) => result.microsoft_roots = roots,
        Err(error) => result.microsoft_list_error = Some(error),
    }
    result
}
