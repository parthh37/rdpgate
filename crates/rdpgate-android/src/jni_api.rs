//! The JNI entry points of `com.rdpgate.android.Native` (a Kotlin `object`
//! whose functions are `@JvmStatic external`). Each one turns its Java
//! strings into Rust strings, calls the function of the same name in the
//! crate root and hands back its JSON. A panic is caught and returned as an
//! error: unwinding into the JVM would crash the app.

use jni::JNIEnv;
use jni::objects::{JClass, JString};
use jni::sys::{jboolean, jstring};
use serde_json::Value;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::Path;

fn arg(env: &mut JNIEnv, s: &JString) -> Result<String, String> {
    env.get_string(s).map(Into::into).map_err(|e| format!("bad argument: {e}"))
}

/// Runs `f` with the string arguments and returns its JSON as a Java string.
fn call<const N: usize>(mut env: JNIEnv, args: [&JString; N], f: impl FnOnce([String; N]) -> Value) -> jstring {
    let result = (|| {
        let mut owned: [String; N] = std::array::from_fn(|_| String::new());
        for (slot, a) in owned.iter_mut().zip(args) {
            *slot = arg(&mut env, a)?;
        }
        catch_unwind(AssertUnwindSafe(|| f(owned))).map_err(|p| {
            let why = p
                .downcast_ref::<&str>()
                .map(|s| s.to_string())
                .or_else(|| p.downcast_ref::<String>().cloned())
                .unwrap_or_else(|| "unknown".into());
            format!("Internal error: {why}")
        })
    })()
    .unwrap_or_else(super::fail);
    match env.new_string(result.to_string()) {
        Ok(s) => s.into_raw(),
        Err(_) => std::ptr::null_mut(),
    }
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_rdpgate_android_Native_version(env: JNIEnv, _: JClass) -> jstring {
    call(env, [], |[]| super::version())
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_rdpgate_android_Native_status(env: JNIEnv, _: JClass, dir: JString) -> jstring {
    call(env, [&dir], |[dir]| super::status(Path::new(&dir)))
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_rdpgate_android_Native_createDevice(
    env: JNIEnv,
    _: JClass,
    dir: JString,
    device: JString,
    passphrase: JString,
    rdp_username: JString,
) -> jstring {
    call(env, [&dir, &device, &passphrase, &rdp_username], |[dir, device, passphrase, user]| {
        super::create_device(Path::new(&dir), &device, &passphrase, &user)
    })
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_rdpgate_android_Native_setCard(env: JNIEnv, _: JClass, dir: JString, card: JString) -> jstring {
    call(env, [&dir, &card], |[dir, card]| super::set_card(Path::new(&dir), &card))
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_rdpgate_android_Native_setRdpUsername(env: JNIEnv, _: JClass, dir: JString, user: JString) -> jstring {
    call(env, [&dir, &user], |[dir, user]| super::set_rdp_username(Path::new(&dir), &user))
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_rdpgate_android_Native_signIn(
    env: JNIEnv,
    _: JClass,
    dir: JString,
    passphrase: JString,
    code: JString,
    keep: jboolean,
    android_id: JString,
) -> jstring {
    call(env, [&dir, &passphrase, &code, &android_id], |[dir, passphrase, code, id]| {
        super::sign_in(Path::new(&dir), &passphrase, &code, keep != 0, &id)
    })
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_rdpgate_android_Native_openRemembered(
    env: JNIEnv,
    _: JClass,
    dir: JString,
    secret: JString,
    android_id: JString,
) -> jstring {
    call(env, [&dir, &secret, &android_id], |[dir, secret, id]| {
        let secret = zeroize::Zeroizing::new(secret);
        super::open_remembered(Path::new(&dir), &secret, &id)
    })
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_rdpgate_android_Native_unlockRemembered(env: JNIEnv, _: JClass, dir: JString, secret: JString) -> jstring {
    call(env, [&dir, &secret], |[dir, secret]| {
        let secret = zeroize::Zeroizing::new(secret);
        super::unlock_remembered(Path::new(&dir), &secret)
    })
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_rdpgate_android_Native_forgetRemembered(env: JNIEnv, _: JClass, dir: JString) -> jstring {
    call(env, [&dir], |[dir]| super::forget_remembered(Path::new(&dir)))
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_rdpgate_android_Native_lock(env: JNIEnv, _: JClass, dir: JString) -> jstring {
    call(env, [&dir], |[dir]| super::lock(Path::new(&dir)))
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_rdpgate_android_Native_forget(env: JNIEnv, _: JClass) -> jstring {
    call(env, [], |[]| super::forget())
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_rdpgate_android_Native_reset(env: JNIEnv, _: JClass, dir: JString) -> jstring {
    call(env, [&dir], |[dir]| super::reset(Path::new(&dir)))
}
