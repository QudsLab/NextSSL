//! Adapter: bee2 BPACE (STB 34.101.66, level 128, curve bign-curve256v1, both key confirmations; verbatim C, symbols
//! renamed `nextssl__bake_bpace__*`) -> nextssl `Pake`. Glue only, no crypto logic.
//! `Initiator` is the party the standard calls B (it sends M1), `Responder` is party A. The context is the hello
//! message of A and is bound into the confirmations of both sides. Messages: M1 16, M2 80, M3 72, M4 8 bytes.

use nextssl_core::{
    EntropySource, Error, Len, Pake, PakeRole, PakeState, PakeStep, Params, Result, SharedSecret,
    Sizes, Zeroizing,
};

const PW_MAX: usize = 1024;
const CTX_MAX: usize = 1024;
const RND: usize = 4096;
const KEY: usize = 32;
const M1: usize = 16;
const M2: usize = 80;
const M3: usize = 72;
const M4: usize = 8;

mod ffi {
    #![allow(unsafe_code)]
    use core::ffi::c_int;
    extern "C" {
        #[link_name = "nextssl__bake_bpace__shim_size"]
        pub fn size() -> usize;
        #[link_name = "nextssl__bake_bpace__shim_start"]
        pub fn start(
            mem: *mut u64,
            cap: usize,
            rnd: *const u8,
            rndlen: usize,
            pwd: *const u8,
            pwdlen: usize,
            hello: *const u8,
            hellolen: usize,
        ) -> c_int;
        #[link_name = "nextssl__bake_bpace__shim_step"]
        pub fn step(mem: *mut u64, step: c_int, input: *const u8, out: *mut u8) -> c_int;
        #[link_name = "nextssl__bake_bpace__shim_key"]
        pub fn key(mem: *mut u64, key: *mut u8) -> c_int;
    }
}

/// Number of the protocol step that consumes the next incoming message.
struct State {
    mem: Zeroizing<Vec<u64>>,
    next: i32,
}

impl State {
    /// Runs one step; `input` has exactly the length the step reads and `out` the length it writes.
    #[allow(unsafe_code)]
    fn run(&mut self, step: i32, input: &[u8], out: &mut [u8]) -> Result<()> {
        // SAFETY: mem was initialised by `start` and has the size `size()` reports; the callers pass an input of the
        // length the step reads (checked in `step`, empty for step 2) and an output of the length it writes.
        let rc = unsafe {
            ffi::step(
                self.mem.as_mut_ptr(),
                step,
                input.as_ptr(),
                out.as_mut_ptr(),
            )
        };
        if rc != 0 {
            return Err(Error::AuthenticationFailed);
        }
        Ok(())
    }

    #[allow(unsafe_code)]
    fn shared(&mut self) -> Result<SharedSecret> {
        let mut key = Zeroizing::new([0u8; KEY]);
        // SAFETY: mem as in `run`; key holds the 32 bytes the callee writes.
        let rc = unsafe { ffi::key(self.mem.as_mut_ptr(), key.as_mut_ptr()) };
        if rc != 0 {
            return Err(Error::Backend("bpace key extraction failed"));
        }
        SharedSecret::from_bytes(&key[..], Len::fixed(KEY))
    }
}

impl PakeState for State {
    fn step(mut self: Box<Self>, msg: &[u8]) -> Result<PakeStep> {
        match self.next {
            3 => {
                Len::fixed(M1).check("message", msg.len())?;
                let mut out = vec![0u8; M2];
                self.run(3, msg, &mut out)?;
                self.next = 5;
                Ok(PakeStep::Send(self, out))
            }
            4 => {
                Len::fixed(M2).check("message", msg.len())?;
                let mut out = vec![0u8; M3];
                self.run(4, msg, &mut out)?;
                self.next = 6;
                Ok(PakeStep::Send(self, out))
            }
            5 => {
                Len::fixed(M3).check("message", msg.len())?;
                let mut out = vec![0u8; M4];
                self.run(5, msg, &mut out)?;
                let key = self.shared()?;
                Ok(PakeStep::Done(key, Some(out)))
            }
            6 => {
                Len::fixed(M4).check("message", msg.len())?;
                self.run(6, msg, &mut [])?;
                Ok(PakeStep::Done(self.shared()?, None))
            }
            _ => Err(Error::Backend("bpace state")),
        }
    }
}

struct Impl;

impl Pake for Impl {
    fn sizes(&self) -> Sizes {
        Sizes {
            key: Some(Len::range(1, PW_MAX)),
            ss: Some(Len::fixed(KEY)),
            ctx: Some(Len::range(0, CTX_MAX)),
            ..Sizes::NONE
        }
    }

    #[allow(unsafe_code)]
    fn start(
        &self,
        role: PakeRole,
        password: &[u8],
        context: &[u8],
        rng: &mut dyn EntropySource,
    ) -> Result<(Box<dyn PakeState>, Vec<u8>)> {
        Len::range(1, PW_MAX).check("password", password.len())?;
        Len::range(0, CTX_MAX).check("context", context.len())?;
        let mut rnd = Zeroizing::new(vec![0u8; RND]);
        rng.fill(&mut rnd)?;
        // SAFETY: no arguments, returns the byte size of the C context.
        let bytes = unsafe { ffi::size() };
        let mut mem = Zeroizing::new(vec![0u64; bytes.div_ceil(8)]);
        let cap = mem.len() * 8;
        // SAFETY: mem holds `cap` bytes, 8-byte aligned, and lives (without moving) as long as the state; the other
        // pointers are live slices with their lengths; the callee copies what it keeps into mem.
        let rc = unsafe {
            ffi::start(
                mem.as_mut_ptr(),
                cap,
                rnd.as_ptr(),
                RND,
                password.as_ptr(),
                password.len(),
                context.as_ptr(),
                context.len(),
            )
        };
        if rc != 0 {
            return Err(Error::Backend("bpace start failed"));
        }
        let mut state = Box::new(State { mem, next: 3 });
        let mut first = Vec::new();
        if role == PakeRole::Initiator {
            first = vec![0u8; M1];
            state.run(2, &[], &mut first)?;
            state.next = 4;
        }
        Ok((state, first))
    }
}

/// Registry constructor. No parameters.
pub fn new(_params: &Params) -> Result<Box<dyn Pake>> {
    Ok(Box::new(Impl))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len() / 2)
            .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
            .collect()
    }

    /// The echo generator of the bee2 test: the seed repeated.
    struct Echo(Vec<u8>);

    impl EntropySource for Echo {
        fn fill(&mut self, out: &mut [u8]) -> Result<()> {
            for (i, b) in out.iter_mut().enumerate() {
                *b = self.0[i % self.0.len()];
            }
            Ok(())
        }
    }

    fn send(s: PakeStep) -> (Box<dyn PakeState>, Vec<u8>) {
        match s {
            PakeStep::Send(s, m) => (s, m),
            PakeStep::Done(..) => panic!("finished early"),
        }
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn stb_34_101_66_table_b4() {
        let p = new(&Params::new()).unwrap();
        let mut ra = Echo(hex("ad1362a8f9a3d42fbe1b8e6f1c88aad50a4e8298be0839e46f19409f637f4415572251dd0d39284f0f0390d93bbce9ec"));
        let mut rb = Echo(hex("0f51d91347617c20bd4ab07aef4f26a1f81b29d571f6452ff8b2b97f57e18a58bc946fee45eab32b06fcac23a33f422b"));
        let (b, m1) = p.start(PakeRole::Initiator, b"8086", &[], &mut rb).unwrap();
        let (a, none) = p.start(PakeRole::Responder, b"8086", &[], &mut ra).unwrap();
        assert!(none.is_empty());
        assert_eq!(m1, hex("991e81690b4c687c86bfd11cebda2421"));
        let (a, m2) = send(a.step(&m1).unwrap());
        assert_eq!(m2, hex("ce41b54dc13a28bdf74cebd1908818026b13acbb086fb87618bcc2ef20a3fa89475654cb367e670a2441730b24b8ab318209c81c9640c47a77b28e90ab9211a1df21de878191c314061e347c5125244f"));
        let (b, m3) = send(b.step(&m2).unwrap());
        assert_eq!(m3, hex("cd3d6487dc4eeb23456978186a069c71375d75c2df198bad1e61eea0dbbff7373d1d9ed17a7ad460aa420fb11952d58078bc1cc9f408f2e258fde97f22a44c6f28fd4859d78ba971"));
        let PakeStep::Done(ka, Some(m4)) = a.step(&m3).unwrap() else {
            panic!("responder did not finish")
        };
        assert_eq!(m4, hex("5d93fd9a7cb863aa"));
        let PakeStep::Done(kb, None) = b.step(&m4).unwrap() else {
            panic!("initiator did not finish")
        };
        assert_eq!(
            ka.as_bytes(),
            &hex("dac4d8f411f9c523d28bbaab32a5270e4dfa1f0f757ef8e0f30af08fbde1e7f4")[..]
        );
        assert_eq!(kb.as_bytes(), ka.as_bytes());
    }
}
