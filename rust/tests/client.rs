use craft_fsshttp::{
    client::DocumentClient,
    session::{Operation, Phase, Presence},
    soap::Uuid,
};

#[test]
fn editor_sessions() {
    for extension in ["docx", "xlsx", "pptx"] {
        let mut client = DocumentClient::new(
            format!("https://example.invalid/demo.{extension}"),
            Uuid::from_u128(1),
            Uuid::from_u128(2),
        );
        let join = client
            .begin(Operation::Join, Uuid::from_u128(3), 0)
            .unwrap();
        assert!(join.xml().contains(&format!("demo.{extension}")));
        let reply = client
            .receive(&join, include_str!("../../fixtures/soap/join.xml"), 1)
            .unwrap()
            .unwrap();
        assert_eq!(reply.presence, Some(Presence::Alone));
        assert!(!client.inspect(1).unwrap().can_submit());
        assert!(client.confirm_head(&join, 2).unwrap());
        let refresh = client
            .begin(Operation::Refresh, Uuid::from_u128(4), 1_800_000)
            .unwrap();
        assert_eq!(client.receive(&join, "ignored", 1_800_001).unwrap(), None);
        let reply = client
            .receive(
                &refresh,
                include_str!("../../fixtures/soap/refresh.xml"),
                1_800_002,
            )
            .unwrap()
            .unwrap();
        assert_eq!(reply.presence, Some(Presence::Coauthoring));
        assert!(client.inspect(1_800_002).unwrap().can_submit());
        let bad = client
            .begin(Operation::Refresh, Uuid::from_u128(5), 1_800_010)
            .unwrap();
        assert!(client.receive(&bad, "<broken/>", 1_800_011).is_err());
        assert_eq!(client.inspect(1_800_012).unwrap().phase, Phase::Suspended);
        let exit = client
            .begin(Operation::Exit, Uuid::from_u128(6), 1_800_013)
            .unwrap();
        client
            .receive(
                &exit,
                include_str!("../../fixtures/soap/exit.xml"),
                1_800_014,
            )
            .unwrap()
            .unwrap();
        assert_eq!(client.inspect(1_800_014).unwrap().phase, Phase::Closed);
    }
}
