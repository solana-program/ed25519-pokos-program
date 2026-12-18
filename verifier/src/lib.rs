//! The `no_std` verifier of Ed25519 POKOS proofs, built to run on chain.
//!
//! [`staged`] cuts the verification into steps that each fit one transaction and keeps what
//! they pass on to one another in a scratch area ([`scratch`]).  The steps check the opening
//! argument of the proof ([`opening`]) and its AIR constraints ([`air`]).  They are made of
//! the proof decoded from untrusted bytes ([`proof`]), the configuration of the proof system
//! ([`config`], [`hash`], [`challenger`], [`gate`]), the extension field arithmetic that is
//! cheap on SBF ([`raw`], [`raw_air`]) and the periodic columns of the AIR at a point
//! ([`periodic`]).

#![no_std]
extern crate alloc;

pub mod air;
pub mod challenger;
pub mod config;
pub mod gate;
pub mod hash;
pub mod opening;
pub mod periodic;
pub mod proof;
pub mod raw;
pub mod raw_air;
pub mod scratch;
pub mod staged;
