//! Property tests for every decoder that touches bytes from the network.
//!
//! The contract is narrow but absolute: arbitrary input must produce a value or
//! an error, never a panic, an unbounded allocation, or a hang.

use nearo_protocol::{
    CHUNK_SIZE_MAX, CancelReason, ControlMessage, DeviceIdentity, MAX_CONTROL_FRAME_BYTES,
    PairingBundle, PairingCandidate, TransferRoute, decode_control, decode_pairing_payload,
    encode_control, encode_pairing_payload,
};
use proptest::prelude::*;
use uuid::Uuid;

proptest! {
    #![proptest_config(ProptestConfig::with_cases(512))]

    #[test]
    fn decoding_arbitrary_control_frames_never_panics(bytes in prop::collection::vec(any::<u8>(), 0..2048)) {
        let _ = decode_control(&bytes);
    }

    /// A declared length must never be trusted enough to allocate for it.
    #[test]
    fn a_huge_declared_control_length_is_rejected(declared in (MAX_CONTROL_FRAME_BYTES as u32 + 1)..=u32::MAX) {
        let mut frame = declared.to_be_bytes().to_vec();
        frame.extend_from_slice(b"{}");
        prop_assert!(decode_control(&frame).is_err());
    }

    #[test]
    fn decoding_arbitrary_pairing_payloads_never_panics(text in ".{0,4096}") {
        let _ = decode_pairing_payload(&text, 1_000);
    }

    /// The prefix is the only structure an attacker controls for free.
    #[test]
    fn a_well_prefixed_but_arbitrary_pairing_payload_is_rejected(
        tail in "[A-Za-z0-9_-]{0,2048}",
    ) {
        let payload = format!("nearo://pair/v1/{tail}");
        prop_assert!(decode_pairing_payload(&payload, 1_000).is_err());
    }

    #[test]
    fn control_frames_round_trip(index in any::<u32>()) {
        let message = ControlMessage::ChunkReady(nearo_protocol::ChunkHeader {
            session_id: Uuid::now_v7(),
            file_id: Uuid::now_v7(),
            chunk_index: index,
            encoded_length: CHUNK_SIZE_MAX,
        });
        let frame = encode_control(&message).expect("encode");
        prop_assert_eq!(decode_control(&frame).expect("decode"), message);
    }

    /// Any single flipped byte must break the signature or the encoding.
    #[test]
    fn a_mutated_pairing_payload_never_validates(position in 0_usize..600, value in any::<u8>()) {
        let identity = DeviceIdentity::generate().expect("identity");
        let bundle = PairingBundle::new(
            &identity,
            "Fuzz device",
            2_000,
            "0123456789abcdef0123456789abcdef".to_owned(),
            b"certificate bytes for fuzzing",
            vec![PairingCandidate {
                route: TransferRoute::LanQuic,
                address: "127.0.0.1:49494".parse().expect("address"),
                priority: 0,
            }],
        )
        .expect("bundle");
        let payload = encode_pairing_payload(&bundle, 1_000).expect("encode");
        prop_assume!(position < payload.len());

        let mut mutated: Vec<u8> = payload.clone().into_bytes();
        prop_assume!(mutated[position] != value);
        mutated[position] = value;
        let Ok(mutated) = String::from_utf8(mutated) else {
            return Ok(());
        };
        prop_assume!(mutated != payload);

        prop_assert!(decode_pairing_payload(&mutated, 1_000).is_err());
    }

    #[test]
    fn a_truncated_control_frame_is_rejected(
        keep in 0_usize..64,
        reason in prop::sample::select(vec![
            CancelReason::UserCancelled,
            CancelReason::IntegrityFailure,
            CancelReason::ProtocolError,
        ]),
    ) {
        let frame = encode_control(&ControlMessage::Cancel {
            session_id: Uuid::now_v7(),
            reason,
        })
        .expect("encode");
        prop_assume!(keep < frame.len());
        prop_assert!(decode_control(&frame[..keep]).is_err());
    }
}
