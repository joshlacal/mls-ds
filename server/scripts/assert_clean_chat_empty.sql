-- =============================================================================
-- assert_clean_chat_empty.sql
--
-- Read-only Clean Chat zero-state preflight gate for OpenMLS 0.9 cutover.
--
-- This script validates that the Clean Chat database is in a strictly empty,
-- uncorrupted state suitable for forward deployment or pre-distribution
-- rollback. It performs NO writes (no INSERT, UPDATE, DELETE, TRUNCATE, DDL).
--
-- Sealed _sqlx_migrations modes:
--   1. Pre-cutover: 75 migrations through 20260824000001 (52 chat tables)
--   2. Post-c855:   84 migrations through 20260828000005 (53 chat tables)
--   3. Clean-slate: the current full catalog -- the frozen 84 plus every later migration
--      (clean-slate consolidation 20261031200001 onward) -- with its exact chat tables and
--      views, sealed in the GENERATED CLEAN-SLATE SEAL block below. Never edit that block by
--      hand. After any migration change, re-seal it from server/ against a private loopback
--      PostgreSQL 16 cluster on an explicit non-5432 port, using /postgres and a CREATEDB role:
--        TEST_DATABASE_URL="$PRIVATE_TEST_DATABASE_URL" \
--          CHAT_OPERATION_CLAIM_ACTIVATION_APPROVED=handlers-and-legacy-apis-sealed \
--          CLEAN_CHAT_PREFLIGHT_RESEAL=write rustup run 1.99.1 cargo test --locked --offline \
--          --test clean_chat_empty_preflight -- --ignored --exact reseal_clean_slate_catalog
--      Review the generated diff, then re-run tests/clean_chat_empty_preflight.rs with the same
--      database environment and without CLEAN_CHAT_PREFLIGHT_RESEAL. The 75/84 seals are
--      frozen and never regenerated.
--
-- Requirements:
--   - Exactly one sealed migration catalog matches with dirty=false.
--   - Exact chat schema relation set: 3 infrastructure + 49 or 50 semantic tables; clean-slate:
--     4 infrastructure tables + every other sealed table (all semantic) + the sealed views.
--   - Infrastructure initialized:
--       * chat.protocol_instances: exactly 1 row (singleton=true, v1, UUIDv4)
--       * chat.event_retention: exactly 1 row (bound to protocol singleton, floor=0)
--       * chat.operation_claim_completeness_cutover: exactly 1 row (singleton=true, count=0)
--       * chat.direct_request_budget (clean-slate): exactly 1 row (singleton=true,
--         pending_bytes=0, retained_bytes=0)
--   - Every semantic chat table contains zero rows.
--   - Public transport tables (federation_outbox, outbound_queue, federation_sync_state)
--     exist, have text-compatible identifier columns, and contain zero Clean Chat
--     lowercase UUIDv4 rows for any status.
--
-- Aborts with an exception on any failure.
-- =============================================================================

DO $assert_clean_chat_empty$
DECLARE
    v_mode TEXT;
    v_mig_count INT;
    v_dirty_count INT;
    v_max_version BIGINT;
    v_protocol_instance_id UUID;
    v_singleton BOOLEAN;
    v_protocol_version TEXT;
    v_retained_floor BIGINT;
    v_retention_instance_id UUID;
    v_completeness_count BIGINT;
    v_table_count INT;
    v_expected_table TEXT;
    v_semantic_table TEXT;
    v_row_count BIGINT;
    v_col_type TEXT;
    v_pending_bytes BIGINT;
    v_retained_bytes BIGINT;
    v_uuid_pattern TEXT := '^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$';

    -- Expected migrations: version, description, sha384_hex (84 total, frozen; clean-slate
    -- appends the generated v_clean_slate_* tail)
    v_expected_versions BIGINT[] := ARRAY[
        20250101000000::BIGINT,
        20251125000001::BIGINT,
        20251125000002::BIGINT,
        20251125000003::BIGINT,
        20251125000004::BIGINT,
        20251125000005::BIGINT,
        20251125000006::BIGINT,
        20251127000001::BIGINT,
        20251206000001::BIGINT,
        20251210000000::BIGINT,
        20251213000001::BIGINT,
        20260213000001::BIGINT,
        20260214000001::BIGINT,
        20260214000002::BIGINT,
        20260214000003::BIGINT,
        20260214000004::BIGINT,
        20260214000005::BIGINT,
        20260214000006::BIGINT,
        20260215000000::BIGINT,
        20260215000001::BIGINT,
        20260219000001::BIGINT,
        20260222000001::BIGINT,
        20260311000001::BIGINT,
        20260312000001::BIGINT,
        20260313000001::BIGINT,
        20260316000001::BIGINT,
        20260403000000::BIGINT,
        20260403100000::BIGINT,
        20260404100000::BIGINT,
        20260405100000::BIGINT,
        20260406100000::BIGINT,
        20260407100000::BIGINT,
        20260418100000::BIGINT,
        20260425100000::BIGINT,
        20260426100000::BIGINT,
        20260427100000::BIGINT,
        20260428100000::BIGINT,
        20260429000001::BIGINT,
        20260429000002::BIGINT,
        20260429000003::BIGINT,
        20260429000004::BIGINT,
        20260429000005::BIGINT,
        20260429000006::BIGINT,
        20260429000007::BIGINT,
        20260508100000::BIGINT,
        20260508110000::BIGINT,
        20260515000001::BIGINT,
        20260515000002::BIGINT,
        20260618120000::BIGINT,
        20260621000001::BIGINT,
        20260622000001::BIGINT,
        20260627000001::BIGINT,
        20260630000001::BIGINT,
        20260712000001::BIGINT,
        20260713000001::BIGINT,
        20260716000001::BIGINT,
        20260722000001::BIGINT,
        20260722000002::BIGINT,
        20260722000003::BIGINT,
        20260725000001::BIGINT,
        20260725000002::BIGINT,
        20260726000001::BIGINT,
        20260726000002::BIGINT,
        20260726000003::BIGINT,
        20260728000001::BIGINT,
        20260728000002::BIGINT,
        20260728000003::BIGINT,
        20260728000004::BIGINT,
        20260729000001::BIGINT,
        20260730000001::BIGINT,
        20260816000001::BIGINT,
        20260820000001::BIGINT,
        20260820000002::BIGINT,
        20260821000001::BIGINT,
        20260824000001::BIGINT, -- 75: pre-cutover cutoff
        20260824000002::BIGINT,
        20260824000003::BIGINT,
        20260824000004::BIGINT,
        20260824000005::BIGINT,
        20260828000001::BIGINT,
        20260828000002::BIGINT,
        20260828000003::BIGINT,
        20260828000004::BIGINT,
        20260828000005::BIGINT
    ];

    v_expected_descriptions TEXT[] := ARRAY[
        'greenfield schema',
        'opt in table',
        'read receipts',
        'add warn action',
        'max members',
        'pending device additions',
        'add moderator role',
        'welcome error tracking',
        'message reactions',
        'chat requests',
        'federation support',
        'remove sender did storage',
        'federation peer policy',
        'auth jti nonce',
        'federation commits',
        'sequencer receipts',
        'delivery acks',
        'delivery acks unique',
        'idempotency cache caller did',
        'delivery ack verified',
        'federation clean break hardening',
        'federation peer policy audit log',
        'create blobs table',
        'group metadata blobs',
        'blob convo id',
        'messages convo seq unique',
        'replace reports with spam reports',
        'drop read receipts',
        'add confirmation tag',
        'group reset support',
        'drop message reactions',
        'recovery failures',
        'reset votes and epoch authenticators',
        'messages wire epoch',
        'reset votes failure mode',
        'commit health columns',
        'groupinfo 404 health columns',
        'crypto sessions and delivery events',
        'key package state',
        'durable outbox',
        'reset reminder state',
        'message timeline seq index',
        'group metadata conversation scope',
        'drop plaintext metadata',
        'external commit audit and freeze',
        'inline 404 bootstrap gate',
        'reissue welcome requests',
        'kp audit',
        'welcome messages recipient device id',
        'unique open reissue requests',
        'reissue request status',
        'key package reserved state',
        'kp first served at',
        'mls transition authority',
        'device auth binding',
        'sequencer receipt generation',
        'chat protocol core',
        'chat protocol delivery',
        'chat protocol blobs',
        'prepare welcome provenance backfill',
        'refine welcome provenance quarantine',
        'welcome supersession provenance',
        'restore welcome provenance deferred triggers',
        'finalize welcome provenance triggers',
        'chat operation claims',
        'exact operation claim mutation kind',
        'defer operation claim principal fk',
        'activate operation claim completeness',
        'chat g7 inventory entitlement',
        'reset request revocation terminal',
        'enable send message operation claims',
        'chat service auth admissions',
        'chat nullable legacy dpop jkt',
        'fix expired inventory session gc',
        'chat performance indices', -- 75: pre-cutover cutoff
        'chat actor ds mapping',
        'chat federation routing',
        'chat federation delivery receipts',
        'chat federation outbox retry',
        'chat historical bootstrap quota',
        'chat historical bootstrap application',
        'chat historical bootstrap cutoff validate',
        'chat device push tokens',
        'fix inventory session gc scoping'
    ];
    v_expected_checksums TEXT[] := ARRAY[
        'c576503a14746c83ea90b19d3e370012efe9a244830cbe9188be669fe8cfefb321f6a771d880f8cc205761b671079bfe',
        '110ade98598f25b55445eaf7ca7987a54ddb3200238faf2955c410a389e1cc9d7fb78d31c6b5e9e947b0dd325c50109e',
        '7b6851f0beba789559c48e9ef2e08df7d422a75d68a824e4b5a388f49e9a1c44ce4a84ba78644596c9ec9c98271bc50b',
        '682d1a58ac3a609cd2c37ef823b7ce18bca0139897e976e546b1e1daf6a0efa9e2da0f9e946917cd7dec47a6d698e8ae',
        '99fa7ca60529ef2336c65a2499eda11d9ef52bd94ac87aafb5a4ebfdcd94ccc5444639e9b5a0fa65da1084c307ce11c0',
        '4f2d852085ee4b26dc1342a0cac11c0792f9fef4fe04956a31b24c4c3b947a23cdee53fcce7b2bd38c2021b3bbced55e',
        'ba0a93d9cb5e3d22731b550f8c293b2c9a1d5b7a93702fe34540c822abd24dbb0ec6762857b723aafdffbcf34e1a075b',
        'f6a317ded9426f0e5f6a5c426c699f625ad78c2f12268ecbe68f139838c1653cb30828b156a681d4940cc102d413054c',
        '6db4bf11bd02a7c756c2a8c73544a83677773b35b374a4dd0f5dc1e52512634453a9c48259aa48057c3519fdba39774f',
        '8e53bee9e3b613c2838a2ab97f63ae80cf13138f863dc30b46df48490dcfb80b57d20ed90237148413d0da5763165173',
        'e304ec2af1fed912f801764a55e914bf530a16e2a44ca2481d58d8f2d6acda0cde9ceb927241f1dc2ee25f18559f15fa',
        'dafb956de7fd1cbe46a22ca1066fbfa0ef904f1eea198ba8cc0e9f54a5b9f47a51ada04f184f97c5a75a9f6affcf0faf',
        '6f53140fc1191cfc67a008c35abc7aa786364fb3e427c1404053782c1fa3c64bcc7e1d0a438ec263906db4285a37271a',
        'a653190a473ce3535c946769e8e269173fcf22c1cc6196063eb9461e4766bc084a57c61d2b3a4ffee4b5a1b4da06856b',
        '8c68047ef3c3010d38bc7668a28eec61f0d70c36d6dfdec70fe4017fcf22acf52e52a77ecd7eefc87d69b51cd3796949',
        '12fcc8c8b446d37176dbe5f644dd2bd6cb52314c6eb22d47d6d77bbe86062cba7c72182250264d112b6c3b06569479dc',
        'a376b5cfabe46f25deafa58e780588a2d3e8f2d8dd3c6af96f15239f563652da06c8e748504ff4cb13faed9a88fc6c93',
        '674f31ce93a1d4887465b3567303b0e744d523ecabce9dbf5ecf2f56d9783b165deff3432f7bee6f1f98c9cee4d5bb53',
        'fd66c11ba60c87caf4efdee3e4bef6aea8224963b9c848e124c93127177e4956e4278ec0c9b4200c3eaac69df2382023',
        'd5e4d3278b6bd6bb1ac5320a4879f5827747a5d244bb9d4bc1e97137b786823121ecc367ea033d6fe8c6691a168db78a',
        'c84fbe5d28ac614353208dd2b8357d5be5c943161ae1a6e1dc93ccc6be79c9891e1374c685547b2e1bd52ab6aab76d88',
        'ca9820176cdf6b5ee95dd22c089bf1a3c2650520c194d528d7bd0fbf47a08caf9ad791cd11a2773b45f4fc7c655b2e58',
        '99d73fedb97233bbc08245607d98681bc4c27424b920e584a62e292cb9cecf55c5d42e07fda084a4675c17426fe472a0',
        '5ac3c48ef3f94735334c704ce9cef4208793d2d7ed1e4e2f6459d4a87cc980ff9c0e51894ebd029ad860d3e347f8b948',
        'a6b2ca40d0db4d6926117fc0a66f3f225324737fd257554609f3dfb7b22c9654faedf2148bafb14793735ac4f9ca16e2',
        '495b17877fec10c7e2197c0fe9012ed02d3c9b36883bcb339082afc86b347568089ad3845c41408d21eb3d9d5f1d0bf2',
        '4729f4e5552c743fcd30aba9c6d868cf5e0f4e3aa5a421ae4b22431170ef6c082ac1fa226a57cbf306d9472c1ff71763',
        '8828c6d81fbfdc6e90cfda2a78856e40b6c95005e8c1cfcf870eef037881a013fad4f1d15dc712dcfbb6d4f0d9517b45',
        'bb87e7076ae562744562491c80e5b6e3a22d4be3866964e53f814c73e6eae904766c626cf8914bd4c04784775b047b0f',
        'f9f391d25bebec023ce0be4264b65e2938920dedd68c4bb5cf62cce30eaae70d2a2f02fc8368a0c64b57d5c74c599d3c',
        '44fe4959f49b81b88ee73ae89ec28b6bf162417a3a57ca09351ab07319be964b0a3e1884122a495c009bb47d028f0e20',
        '21c4341c16804297a58efdb9fb33a0cb7716bde28bb72c311debe5b76af4292b437b899f0fcda5ad0d46a5216891426d',
        '8c746805af909ed4720aa7ad2f97c02b69f593ca8886e2b01f7d5c4c459b8b8b2bae5fe3e1a31ad5b26cac837ed12f1a',
        '56fae1ad437e6e2def1c67c0b4d112cd926b4350fc20d0f32ddd98fc581cab4f6f98af915fa10508a8f27cd43e3437e5',
        'b7c4e5dd366214f34853a2fa7b890f9bea9ad7f6362cf413368b3eb8e6f97d843f76cfb2cd44e4132e1a312343c5dbfb',
        '27dc8b75d106103ac465847a800562ac4db9667de082d8f9ae78a28b817293f4a3f7b7225938a9a236de608266595157',
        '4fc14ba4c6752e62b234f08a5fa3c53118f417205a311c07148bb295ace302cf781f64caa1955cfc519d02c215460d57',
        '8e7efe2830d0c9800bd57763e827a98299905119a5f75735470175aff965188ac020217892b370f59f7ef9bf1275d2f3',
        '73e141e451b0c0fb9fc3a37a028e6406b542c54ca2a7b046b9f46a50933bace6cfd71c0b5cfa04dc66b2719194b63761',
        '047a332b3f7e87bab4d911c026f5a472fc34d62a53c7fabcea03d3b2fcb5b96be8009779cb4e290cde781518efcf0b74',
        '3d031d2176a963bf20d8af29ab8a38e26425f8ff2f73f4752ea97590d7206e7369c1b7bab93240666f749965453cef96',
        '3d78a24e20947734b43a790418b20643e8c671e766d8d1a761ad01feb4b28ccf3e763f6cdd8fff90f08c32c19c2814ad',
        '2deb305652dbf872858212aae3e9144dfc989a1c3300ed237a4dc146e95b36e902fca3e058b37b8f68ccc9edfd6d39b7',
        'f0eda6dc4a152f6158298c7186ea7ed7a9a0b913565544f525ddf1ea0b2855da936d857754bece2c322b85bcccecd5f9',
        'dfabfec6d3ce41bac0f456356f83df0b3b1362f97db710e0d0085c30e52fec85345327f4b12396364f9718b5fa375df6',
        'b5a13b49c640f2fc9d270eefba9a3133d6a7db97b3a352feb0ca6509f7ae8fea69407cf0ce7cb734852b619d30e91bd0',
        '3a82b38436e479c3733924ec0d02b838de1c64ca02e3107fbb95fd4262b283c672d5de038637982b2cd909114afdd768',
        '6f18c30f0164c6cbef1a08de8f8996ac4c09e59196d83c5fe49f2f2004e4cab2304c103f7f7175abed21ebdc4e334283',
        '88815f2c9b11d28df5242f2da360646e8d9161b3db501352aab96375cca7400d5d2991025acb6044340759d4fe08da0d',
        'e6f237fea6c4f8fecc7126cc30da9029a2a27b181e76d9d042288e0ddaf2d0890fae7a6f17cab88e3c893503d0e957d9',
        'b8296ead5b85c7f160643c91c8c8e3b8fc524f5a7180cb0cedb3474bd80fc3dfd7086720c1ceadf17f980e0ccc2051d3',
        'a0783c08ff0788e5b9cab7e711769d2b673307dc39d751c0260e40fc620812c3ab5bcbb350cd24fec1307c096eb349e1',
        'c88584a6d44c225ae0ad637d0c4051cc73487b6e13dd6aa69b2ec755bac2e81f0e3f0b2e6dba0fd9501cd1a1d14785b9',
        'db4df9d83f7030f5d9b4617a28d7d1130fb93acc8fc99a317e03ed2854aba2991dc262de3b21bf91b17680239b0c80ce',
        '97c6abc525bc50bab175130625551db85574d977e5d96b074554724fcd0cb1d7a620f31cf17cb6b765752193daaf3a66',
        'e178cc268e01aa4687b7b619d075368de481b55f437f1411713298efde61ce0669b45b70ae9a720425484689c0d1983b',
        'dd48feea7beafae59fbc11516e8c1ae91382b356b80366056f71d2493c10923bd39ff0739fe08cb4b0452b0ec82132ff',
        '86952763aaeb8f4cf8a8a18dd5d022a5357d450193e265a18da5a771513b9d4c7c8408bad27c4f4ba3b712b41b80e504',
        '310101886f60d3a663ee5df829bbc86a96a45e23adee754220d3b06fd74acfd708d23a138124872a5177244d3e14e8eb',
        '3f3d1660193bc37aa8c9876e636a4918f59404f0e055f509b9a67158b6028d947adc299c4d776a693bf8b75e647d90a8',
        '8dd0a595288182e2c36aed67d7155138a0817deb5d236dd1eaea50f066a90d7949f60c0de6bff5c9e8bd28e4a1c50de2',
        '78c31ff78db5b8889fb00cb7024186a0f048975fc7a059c667e326162e3f338396d9760143367c9206802d21269484f4',
        '1b29d045575aea2552ac10bdb61451662d51bca5afa75827e030e5dd859eee0d1664e12a69ecea9692e0fadb2a8df4af',
        '8bd956b8383bea542c6d591ae7721b92b898cb07e49b503131bedfbb511937147766569bcd2b23da11b226decffec495',
        'fd71f2eb5235226371f113b5738b752b27e901b72810e9ec1e1f201e979606e0b09a16be087103e4146b4fb9f8bdff8f',
        'a5c0225818e350415e0ad3a88c5016d621a75bb64563f97023de9d27498cf113d8ef9d95c98621036c15ac3398dbee17',
        'd42c64d98f6af2042ecf5d08b925aaadae01efcd7d1f6d1887c5485e0862d80304bb9ba54506a1876eba54b505d4114a',
        '7de97f6f84a9cfcbf535b990b5aec87930450cf6661c7d8cf11920bdf53fd0fe94623e9ed222a8eeb562c1ee596c5bd6',
        '2c00fc11f1d96b79c3c86320e769d70d52fecb477a8a2bc351151fd2d01e3d4c5df19cbf7a3ac482edbe16a33a0dd60e',
        '36ea55abb2cc644213fad4edd21df3e3ee10e680d63e714a22193eaf483fb022cf76106bf79fdd8a4ba1c285eb64d28b',
        'ae9cc21dd145c3608a57e1f96654b67d53709dba17e3f347758aa8b93830c725d380230751d83f85c497132b8669a30e',
        '2e8cb6bf47498402e56ba5c2fc753114c1d46e0767c98aa243c47993eb4f51a84de89469a8ae9af6bfac751ddadd18ac',
        'd1914c731e0fbf81f5b0a9bf9cd77c12f2943fd940c36b9a351b1156b5ca09b55f2b4b44c6810012b4377f6ac283955d',
        '42790274fbeb43bce44aa9638d23328223042933af03e6453a0c8c3640b9bcf236d0bc0b8cd76e1e5d846be7c6bfc78a',
        'e5f3f169724d2afc84043d80057bf9e494fbc9ad617ced0feaebb469d1be68788e7c19e19a67fb36296b85ee803139e0', -- 75: pre-cutover cutoff
        '57b80b7f4e753c12bd97553fc8308b4eb04f9f2e39809cc32ed2b65337319721d73c31d9acf33b3c8c64c8f516d60c31',
        '0a70985a3b5811483791911b6ae3b9d0ebd0fbcd9fc53363e65c59ca1c71a1cbd2a74fc02e87ba22dd0321c7f30713e6',
        '37ce660ad4630345dfdb0c106631b8926b2d2dfed0780210c072825e3a93f6455ba16a017ffdaaba243afe4c83f5f222',
        '6d20fd054646d7da6de338b9ae27fea7c81a19569dfebc6231de5bc23bc79ca9aa22ab790cead55d82b06846f81dd799',
        'c063fd2991cb28ce6947c587f11e2316bb5e02587873d86e89ff74476f880796c63ca1a90064f70c10fe7ed7cc0eb293',
        '7095f7c32b74c6660fcf8c03610ee88c8db5330639088a907fc996a20d7f47f948ca43ff64cef014a1107bf9626c0013',
        '4e2387ebf31369278e1504a8e00e548a0fd80eafc2adb5a461c01ceab30be2bd84e841eba12a366f51f5a1b1617a3917',
        'f8f4da493f6a3bf6261d2e09d6706ec6b4a395511a1eed6c5a557b5bb119b6f04aeabd9d3514db984e5e695894fe2fb1',
        'cae43253509fd13c468a741f360d1371e0d9a099a67ed951c683b23fb98960861e2d00ed3522d341ff026801f86059a2'
    ];
    -- Base semantic tables (49 tables present in the pre-cutover and post-c855 modes)
    v_base_semantic_tables TEXT[] := ARRAY[
        'principals',
        'devices',
        'device_keys',
        'device_revocations',
        'dpop_replays',
        'idempotency_records',
        'key_packages',
        'conversations',
        'generations',
        'generation_states',
        'participants',
        'member_devices',
        'metadata_snapshots',
        'key_package_reservations',
        'reset_requests',
        'leaf_recovery_requests',
        'leave_requests',
        'relationship_projection_revision_allocations',
        'relationship_projection_snapshots',
        'relationship_projection_relationships',
        'relationship_projection_declarations',
        'transitions',
        'entries',
        'message_sends',
        'application_intervals',
        'application_schedule_terminal_proofs',
        'entry_recipients',
        'welcome_bundles',
        'welcome_deliveries',
        'welcome_dispositions',
        'recovery_work_items',
        'events',
        'event_recipients',
        'outbox',
        'inventory_sessions',
        'inventory_conversation_items',
        'inventory_welcome_items',
        'inventory_recovery_items',
        'device_inventory_sessions',
        'device_inventory_items',
        'subscription_tickets',
        'blob_usage',
        'blobs',
        'blob_upload_tickets',
        'blob_bindings',
        'operation_claims',
        'inventory_page_receipts',
        'event_cursor_receipts',
        'service_auth_admissions'
    ];

    -- BEGIN GENERATED CLEAN-SLATE SEAL
    -- 92 migrations after 20260828000005 (176 total, max 20261231000005); chat tables: 115; chat views: 2.
    v_clean_slate_versions BIGINT[] := ARRAY[
        20260905000001::BIGINT,
        20260907000001::BIGINT,
        20260919000001::BIGINT,
        20260919000002::BIGINT,
        20260919000003::BIGINT,
        20260919000004::BIGINT,
        20260919000005::BIGINT,
        20260919000006::BIGINT,
        20260919000007::BIGINT,
        20260919000008::BIGINT,
        20260919000009::BIGINT,
        20260919000010::BIGINT,
        20260919000011::BIGINT,
        20260919000012::BIGINT,
        20260919000013::BIGINT,
        20260919000014::BIGINT,
        20260919000015::BIGINT,
        20260919000016::BIGINT,
        20260919000017::BIGINT,
        20260919000018::BIGINT,
        20260919000019::BIGINT,
        20260919000021::BIGINT,
        20260919000022::BIGINT,
        20260919000023::BIGINT,
        20260919000024::BIGINT,
        20260919000025::BIGINT,
        20261004000001::BIGINT,
        20261004100001::BIGINT,
        20261004100002::BIGINT,
        20261004100003::BIGINT,
        20261004100004::BIGINT,
        20261004100005::BIGINT,
        20261004100006::BIGINT,
        20261004100007::BIGINT,
        20261004100008::BIGINT,
        20261004100009::BIGINT,
        20261023000001::BIGINT,
        20261025000001::BIGINT,
        20261031100001::BIGINT,
        20261031200001::BIGINT,
        20261031200002::BIGINT,
        20261031200003::BIGINT,
        20261102000001::BIGINT,
        20261102000002::BIGINT,
        20261102000003::BIGINT,
        20261103000001::BIGINT,
        20261103000002::BIGINT,
        20261103000003::BIGINT,
        20261103000004::BIGINT,
        20261103000010::BIGINT,
        20261104000001::BIGINT,
        20261104000002::BIGINT,
        20261104000005::BIGINT,
        20261104000006::BIGINT,
        20261104000007::BIGINT,
        20261104000008::BIGINT,
        20261104000010::BIGINT,
        20261104000011::BIGINT,
        20261104000012::BIGINT,
        20261107000001::BIGINT,
        20261113000001::BIGINT,
        20261114000001::BIGINT,
        20261115000001::BIGINT,
        20261116000003::BIGINT,
        20261116000004::BIGINT,
        20261116000005::BIGINT,
        20261117000001::BIGINT,
        20261117000002::BIGINT,
        20261117000003::BIGINT,
        20261117000004::BIGINT,
        20261117000005::BIGINT,
        20261124000001::BIGINT,
        20261124000002::BIGINT,
        20261125000001::BIGINT,
        20261201000001::BIGINT,
        20261202000001::BIGINT,
        20261202000003::BIGINT,
        20261203000001::BIGINT,
        20261203000002::BIGINT,
        20261203000003::BIGINT,
        20261210000001::BIGINT,
        20261214000001::BIGINT,
        20261215000001::BIGINT,
        20261215000002::BIGINT,
        20261224000001::BIGINT,
        20261225000001::BIGINT,
        20261229000001::BIGINT,
        20261231000001::BIGINT,
        20261231000002::BIGINT,
        20261231000003::BIGINT,
        20261231000004::BIGINT,
        20261231000005::BIGINT
    ];
    v_clean_slate_descriptions TEXT[] := ARRAY[
        'chat historical recovery package mapping',
        'chat direct pending inventory',
        'direct request preparation',
        'direct request publication',
        'direct request lifecycle',
        'direct request welcome delivery',
        'direct request budget release',
        'direct request attempt null fences',
        'direct request publication integrity',
        'direct request lifecycle fences',
        'direct request acceptance claims',
        'direct request retained artifacts',
        'direct request lifecycle slots',
        'direct request welcome slot digest',
        'direct request signed json projection',
        'direct request nul comparison',
        'direct request entry identity',
        'direct request push bindings',
        'direct request push outbox',
        'fix direct request lifecycle close fence',
        'variable receipt authority keys',
        'direct request capacity abuse fix',
        'federated transport inbox',
        'expired federated lease release',
        'c33 coordinator hardening',
        'federated inventory conversation items',
        'reconcile conversation identity whitelist',
        'labyrinth mailbox and directory',
        'labyrinth threads',
        'labyrinth orf and attachments',
        'labyrinth device binding',
        'labyrinth attachment refs v2',
        'labyrinth retention',
        'labyrinth blob gc pin',
        'labyrinth lookup indexes',
        'labyrinth review2 hardening',
        'labyrinth space references',
        'generated transition wrapper kind',
        'labyrinth security hardening',
        'clean slate spaces only',
        'space host operational state',
        'fix wipe closed conversation operational rows',
        'group transport entry recipients',
        'group key package exports',
        'conversation close terminal entries',
        'remote application ciphertext pruning',
        'remote device key history',
        'remote close authority',
        'federated key package reservations',
        'direct request opening pruning',
        'remote group memberships',
        'direct request opening pruned bytes',
        'idempotency payload erasure',
        'direct request transport wakes',
        'drop request push bindings',
        'queued copy conversation indexes',
        'wipe returns whole retained charge',
        'direct request route answers',
        'postgres churn partitions',
        'application send order',
        'remote lifecycle recovery bindings',
        'wave2 multidevice and spaces nov12',
        'wave2 r2 archive watermark',
        'pending device promotion audit',
        'recovery shares',
        'account deletion retry binding',
        'account deletion operation bounds',
        'transport retention time',
        'account deletion relay receipts',
        'hosted erasure obligations',
        'remote recovery package transfers',
        'pin search path for extension calls',
        'moderation account labels',
        'space uri at space',
        'pq0010 protocol capabilities',
        'invite links and join requests',
        'preserve invite delivery receipts',
        'space grants',
        'chat device origin',
        'push recipient settlement',
        'pending device expiry',
        'partridge cutover and trust tiers',
        'pin pair coordinator per generation',
        'reset request sequencer migration',
        'restore historical bootstrap invitation quota',
        'chat account deletion records',
        'space write grant locks',
        'channel kind and moderator role',
        'channel events',
        'channel scaling v4',
        'channel od1c workspace binding',
        'channel validate constraints'
    ];
    v_clean_slate_checksums TEXT[] := ARRAY[
        'a66f9dc9bd5f8f1cb3da0f3ddfcb64c08fc068de39602891e584c86cdbaebd1de2d29b6bb46959155496639ad12f9c5d',
        '82708d24b2deb72452ebdaf28749aa86ed95075f7ed920c4cc5526962e2ae9f9d8561a5029fc853ba654564d76ef63f1',
        'd4d3527aa77b8fe91d8d754f72290b682571cc6731866d72c059f10d4b2f7cf8ef629069737addeedaabd6f6eee682ca',
        '7fda0b09fcdef20e4da2e1701f6a56c12f636f7881b46e2f6e249cb0d5fc2aa63c734dc07cbb543169398253e29cec9e',
        'c51bc3851c68556437867249e163fd320fd792f62401695df1c5e9182aa5141687c5e193fdb9d11a37d7ff6be3811572',
        'a93682f234ab1c2efdf98d6da51c444d89d750a224b67117f65e34045d54e6ada28c69858433bfc93be70c8e4b7827c4',
        '0c2e4c2b2b5f3fe662e5d91ae85969825ac932ad708e4840cfa3f426414462d678547e49e481ff9eeda531f40828fad0',
        '871e44752b1f8e35a684589ada95e2bdfdf88c667c6e371bdbae15f8ff2e6bb513fbc369b74bc4bd9244c6e693f9ac4c',
        '6f6192cd5d620becadd5bcd47cb38e50b30ab999ea7c3c410804a527bcb23aaa10f3913098211ce072cafdb6591af6db',
        '64dcfb75a6adc3ed3509cdb6e439ff745813286e7baad2b0ad3c71bc5722694eef13bd4e12e048636e5c27a2964e65d0',
        'c1210eb15ecc821c380acd4fbc3fff471d6b42304d38f60f6c6acb9e7b91f233421e32ce18d99802b9e6fdd050d72e9a',
        '598aea96b9a02d6c3c24937e81929c14496cdb24698dd8be9a091609c8d40975f5957242a5a81aeeedab2cb79cb36288',
        '158cee3681184afb77ba824c3357717f945027d93ba75c33b1f5d5cc568d6098e33b0874a5465a6d76cbca72a2d604bf',
        'dbe9835b66cba3edd3c21ca1756ae1ee2b13a8c0fbb67fea3dc3b1f754bc5eca90d7a36fff1ff10c6ad568f52eb3312d',
        'd8170f613b3c2c2fc087b8ab7c5f24d15dd4379ba3605048390beccbdecdd85a525f5d70c3b340d98d053c543d924156',
        '2f47a3019d459b7989f544773da035e10914af95b85ad553afd70e84367189085a3c8507b7314bfa84d4cc4335a1d8b8',
        '157cac50d04bd77388897fe386acd915ece5046c40923dec21675726ed091ac5b709691664a57241f67c8415e73cf29d',
        '483aee1650f60a488d2a6498c11e4ce229906889ca1a655c37f080fefccf610bc4f552b06a63719ff471f95c060360f8',
        '813c165f4e1739fb81d1cd26b2e1cea505745b1df77d22d6ca4882ba44bf2a9446a0929be20320e04a22c93e2bdc380b',
        'db45c270c4f162078319724213518f3d3186ab5883ff75729e253663874738a001fa61af41791065eeca2f8c76bc1974',
        'dc201702f4e21d124b664a81d8cc60105d92c2ba7fa9e7fe3ea8523e4a091adfc54b0f57663efab00cb46815cf6029ea',
        '5b6d18e3f9a43bccf357ee37f0df7b322d956369fb55cd036fbbbdb4e63f5c291730ac10885b6de511a697cb365939ca',
        '392d0137456574b46aeb05d71fdd6a9084bc364c102fa206f64a48c26441355fad52b3568386b5574aa8bedc15882e5a',
        'f8b78fd5368f0d9521ec0498f14aaf7f928be8ca4cef35c7e794aac7ed72970a7337e348675ab9eaf873351df3c5b0c5',
        'ebc8d84f7b7ad0dd3005fb268956f52a4b9c8bea8134ae5fdeee94fda232e222d816dbbbf16a45d7420f3a5099a7c5e7',
        'c8cd858bc6805485334ad90e96673123b215591282f9625c55e2315a624430f77460fdda0e444a61abffe45433f0a9b1',
        '10579dbb921d3e024a5bdc6ac221e1906d381375849a127da3b3784dc36630d0e50ff624485464d04d66b1a10e074a53',
        '78413b0611149fe8b7208d065ea455d05cef061ee2f213030bc41a70ee96739928dcdc126d550c0f6898dbf6e95c74c3',
        '0c57cba0d98367123234c154be7e6d1f26a304aff48b34ea192d2698f0f564629ac15ad6b5e32237c12d1aecc9e46b04',
        '118124f987ae00db52e938aaa627a14721becb8ceda48bd4aa0dbfe799cc0004f3120c7297c1956db3b772a3f1413764',
        'c5f6e9627a9ff1fb5d2da93c17a73dcef74679d57a5c3d7cf12e86f45c814d8e9e45797b2547abaa37621e99f39ac50e',
        '2dcc30aeebbe4d2de63ef0b794beef8a9958665f6df391011b56515c963cce6cec89c0c60e7e357bb54a32d4e9be12c4',
        'b7ce72e7f162c626695739dbf5a62c6eb59126c95629e24c6c5c94857f0638f1e29c6f71a7eac5a2798e6b820e2a7b53',
        'e3efe50d180d6250c722918628ed7334cde492246460f18dc92ca6ebc2a3ae7b43f5be9dfdb35a341439f7f25994f740',
        '0e5908d59cbe9758b1de17fb06aefff6461c3592df05a3493012d892b23ef0d045476b14d97b41a895c52c896a672f54',
        '990321ab67d1bb32f19e5f98cb1647f7c6267663b91b69d922efacb50a5fac3c1c384724c8c10ba18bf6afc7b02ce61f',
        '1011321e3d877785ecb846e84a44d347d6478e6ecaa015b2aa0833f571eb6a784eb8cc1c2e69bfe6aaf9efa6f3ec0748',
        'ab163acf42140744e86c5892e434068f14c31830e396e38ed07d814d4ca4936c6f7c348ec92bfa7993b4acbe525db983',
        'e21a41990ae1234c2b438fc69011636037a7bd83ace728c30afafb2b16ab4e22221cd1215638ac3348d8336e99402051',
        '9680fd2643b146edb6168f68d39ed3f164429243a4777273a89e63cbb081bfc9847eba4fecef998ee102766d09d1a829',
        '7b332d3e52efd64bafd7275c078dff9bd06769582f811974639f35600afcbb9988eb17c8783acb57f66cbcfa8c1a1dbe',
        '4853b31de7c5960b546089db2128d2c9095ac661734ba8991b484b5a4bedb8420ee70bb063d8642278a362ca23bab96f',
        '918fb25c2c7c6826ae18eed9c38241efee20d27214e7c42dce5fdcccd7a02adcc73af45f0aa69747aa1e2ecfe40f2195',
        '17d3d172e4c8340a80f2677fac9387ae69c8210a3cf4c4a9bc6d08375a99ac1fbf78488f891a114bc96da3b56d300554',
        '3b32d6d3b3dab9d0f785d48d8b9a1b352e7c5329ff3697bcf83fc00744fe91edf4b1763243e4a17dbab885c344c57e30',
        '466647e8460b4adc227121657ec018efaf3090418738a70c696810171a9f38cf69e80eacf8886310ecfd8829bc5ce733',
        '91b930f69cace280a19491183245f1f9a8264ef29d764ed140eab1b51620711ecaf27c23dda653e90d7ae76d7ea6d403',
        'be9da0be3ad629454e6a9bb363d62da4dc57039ec23ea14d10fc9e23fd1c97f36ab3fc89484208c12aded25709c1ee6c',
        'eae9b35f98c3ed6bc1317f6cee98b48826088fd84177dc4db00212b603c787771f2418ad441a1444f12013cd9498efd0',
        'bd09b55f977c4f553dd73b7acef87070998e705166b3c9d1ba3fd10a546d7a2810f78ca238d300de220ec748edfdaf39',
        '83b71d0b116da7807a4ee1238d44b91407fdaf561c3b1b0315cfd757f7803b78d992517fd55d32a3cffbff535a9a5e42',
        '60334191b8c21241f5d8b437f060dad185d27258dda758c476412074fdd44500992a8dd5e1f2ac365ce2d4b468734213',
        '101b2b1d966f50650a5edc27f303d91b44b2282124a91e2d9ae7782f19cf4ceb8b674d3fef5d0aa45a0d388ade50382e',
        '98d111c435d605aefc99581798b4a904e3f000081cf904788e1b6b78f0e8bf1b525b941396b0955cf71e36b79c63e4b4',
        '9a8a8aa3209fe676c70d7c84eac3b00b57e480513809228f3b3df8c4204efba0ee9e8c281f97a65709d0d259c43a37a0',
        '4f815c232b88a8ff6b7b885288926493d24ce3ec418445fbd52f4bdc60dfda7f0021ca96c3f92c14ede138cd66bc75c1',
        '2683e751903eadd28ba7b7df9a2d43a7eb10c62fb5a6bf644582dcc92565ddca85b0cccd1e7efcefcbb7f9d2f3880a8b',
        '6a8bce9ce6af92567d62820ca40464860a14b56b47d72f91f51649b1e98ea095ce9ea233258b7cc7cbf26e379516617d',
        'e9700954fc90dd3f99c47eb93eddac7f233e2e2f274f01882c49144b2c9d7499ac60e277f3629039019555c6df9aaa80',
        '457b8d78861a458425a5ed617874a8397547e03fdf2a7038f3ead6737f5cb156b5e9b3fa5df40442a152d72b1279c1c1',
        '78975bab32bfaa527ee1233ad49b36956d91fb4c9fef47533365cabd6c98778b50709a57fda8fa5c5933fab388e9e596',
        'f32c9403bbcd7ed6bde26a463912c83f0d95aecffcf7040d5622d4db9e1eb6263db4e0d6edaf7062217098eaa13fe133',
        'a9e60f360a413ff8bcc8a2a1cc083de17c569a0f293cc9c52ac21bd9aacaee6ce3e1762894cb54ef259c7d2d3911cb92',
        '6000aad2cb12b296fac5b4ec6e11c66df8bdbfdff2c209ae52dc4aa174b50ca52854ff373ad3a4258922504f1beb3c0d',
        'd6e2970a0a7fb34a1fe1bccef389d3d487957f0a8a49f82a020b29248a4fa8dd716e2a81b37227b0be540a77a260b6ea',
        'd794a02be9e84436d320ebd91a3c534f2683447085bb92647bfe1746c9dbf02464f5f09d1aa5e74e68d9672a7251137c',
        'cb5453f212f7a736268eb93bea2e7c5dc6bd76ece844eb2c436ed4d7ec618a686e122501362f4ce37dc92a58b083a904',
        '10063fa29142ba09f069c75ffb79c14d6cfe4a5a361e3dbf80b5aa052a09dc1bc8c96350723529448db338ba1fe4746b',
        '80854c0776dbaae4903e09266c840b5d22ba64e555b66257e5608a7905694377bd6b5c6bf674c2fe19fbc81299f71fc0',
        '152e0de5c9c1b963eb247ccbe34b84e7f60bb0f6e578591942cbce5b4a6a3e7d6db5f03fedb63bbf74d97026e7c4edf3',
        'adf2dd561f16f4d7ae83ee3c158c0dbe098a9d1badc83f2632c790f1a43c9fcf22e4f581c96a96b2c43cb56c6765cc15',
        '1e99dfd1a6a20377121be2484184e90ff603f50c05128d674a359398dfd37b7309f33f672ab0fe9537f13b2f67b2fd22',
        '6bbf1b0980d6e6734ec35adbbfe963e452b8a886c03ffba3aa4501ed28e955b4f989de93b82df291d0e62e45c846bf69',
        '897c4b1ed3f5bda25a9291e8c95e9da82965e717f80a9f1a7d2afd279507e25a43c30d578365b2ee387fee73cebbeb90',
        'faec94be0a67f41cfae4a3840be11180d83d571beca58241367547323d3efdec3661c5adcc70f9c674c724a5e560c377',
        '1cde0f0ebd2a82e849a3ededa15554a63dcceea35a40d1a94f2b500ed924fb7c29d0de423aa15b1a035a94e456b781f0',
        '84e90b309a179758269805a50e8150f39ed9d2f2104bc34218f8f710e1cd896e3cc2df60fd3f8332e13d0cd14769af6d',
        '3272d43077e1074a8fecd073112e8d60c122edad42746c757d8d15539330f4a343808b8691f925c56379a90dcd135f53',
        '0cf55e68f6c390451ec1197e42991faf95255e453c6cf34d3c23fafb333c9a6efec823ae004cf36b63012fffd9d7ea5c',
        '39a81a1629cd30c231bf715addfa0e27261ab9d8f7e0d116e13e1f2d107eec2bda2efd2333d8239364fecd914c016725',
        '3b9bc5164264293534641eac6fb5db75b498fc16c609d3d6981f5fe2de025857c571310a55f6648760145d50adc4e64d',
        'ad8b3039abb54060adac26d1357723102b469e7842408d255a88980d0fd8493c449cca96273889d944f268ce060893c7',
        '8ec8b556847e446fb80315cfc335a0d370a5e7bce7976c91c624e2b2ceeb2fab487de00f46702376addb72576788cd3b',
        'cdd829f6c5b7e6c60a25cab72a1c253b5360361bc67dc42f55094524ffc6db957b0c115296b4254621659382e0e00302',
        'a512e32e58d75c467cbbcf1d2e87db18fc3ffe7e341d38ee4fe7ab16f14f9c24a20e04056fcf98b131a3b8bc7dcab9c2',
        '218375d326eac1fb2b356a53af80b6037cce607bbfec67e2250b7ae92b05010ca758ad7fe344415905bf867c80e7704e',
        '75562e1cad8d31b0d409bf2e4a35c1ef53d082739907f4bf57b98756ad194d195c231a46e55c33487d103a4c2d4b04ad',
        'da5bee8cd1ab3c5f7a4a3575721c642d94e06ac9d2ed677c0d9d2d881c2349fa30c8ffc732833a88ecfe48e0b6ddaf1c',
        'd041ac03dbfad11da575ada3282dfe5f35a5acf8cc2167325be1ebfc60394a660488ec4674be7bae32f34d246332cd40',
        '5399622b30391fc7581f2e8e406f7da591b4b49e5fa3eda5d6d3a075097e34b4825d92cb93f2659e1073ba2d8731020a',
        '22416582397078a75f233e59226a41b78bb93eb7fb2f5733b8112f93993195c6cbc90504e5a4f820bd9cca3b2cea216d',
        'da1f9b96308628b68a4c83a74fece87abc5d060820ebe6c13528177bed0d2128ac62ff0b810a66491cea47a5f61e1f5b'
    ];
    v_clean_slate_tables TEXT[] := ARRAY[
        'account_deletion_operations',
        'account_deletion_receipts',
        'account_erasure_claims',
        'application_intervals',
        'application_schedule_terminal_proofs',
        'application_send_order',
        'channel_close_memberships',
        'channel_device_cursors',
        'channel_events',
        'channel_push_subscriptions',
        'channel_workspace_bindings',
        'chat_invite_links',
        'chat_join_requests',
        'conversation_close_terminal_entries',
        'conversation_roster_versions',
        'conversation_space_records',
        'conversation_space_subscribers',
        'conversation_space_syncers',
        'conversation_space_writers',
        'conversation_spaces',
        'conversations',
        'device_approvals',
        'device_entry_acks',
        'device_inventory_items',
        'device_inventory_sessions',
        'device_keys',
        'device_promotion_audit',
        'device_revocations',
        'devices',
        'direct_request_acceptance_claims',
        'direct_request_attempts',
        'direct_request_budget',
        'direct_request_capabilities',
        'direct_request_decision_slots',
        'direct_request_device_deliveries',
        'direct_request_expiry_receipts',
        'direct_request_grants',
        'direct_request_key_publications',
        'direct_request_lifecycle',
        'direct_request_lifecycle_reserves',
        'direct_request_outbound_routes',
        'direct_request_pending_releases',
        'direct_request_publications',
        'direct_request_push_event_recipients',
        'direct_request_push_events',
        'direct_request_push_recipient_results',
        'direct_request_receipt_keys',
        'direct_request_remote_leases',
        'direct_request_reservation_intents',
        'direct_request_reserved_remote_packages',
        'direct_request_retained_charges',
        'direct_request_retained_releases',
        'direct_request_retired_packages',
        'direct_request_selected_devices',
        'direct_request_transport_entries',
        'direct_request_transport_inbox',
        'direct_request_transport_wakes',
        'direct_request_welcome_outcomes',
        'direct_request_welcome_slots',
        'dpop_replays',
        'entries',
        'entry_recipients',
        'epoch_ratchet_trees',
        'event_cursor_receipts',
        'event_recipients',
        'event_retention',
        'events',
        'federated_key_package_reservations',
        'federation_delivery_receipts',
        'generation_states',
        'generations',
        'group_key_package_exports',
        'group_transport_entry_recipients',
        'idempotency_records',
        'inventory_conversation_items',
        'inventory_page_receipts',
        'inventory_recovery_items',
        'inventory_sessions',
        'inventory_welcome_items',
        'key_package_reservations',
        'key_packages',
        'leaf_recovery_requests',
        'leave_requests',
        'managed_space_members',
        'member_devices',
        'message_sends',
        'metadata_snapshots',
        'operation_claim_completeness_cutover',
        'operation_claims',
        'outbox',
        'participants',
        'principals',
        'protocol_instances',
        'push_gateway_bindings',
        'recovery_work_items',
        'relationship_projection_declarations',
        'relationship_projection_relationships',
        'relationship_projection_revision_allocations',
        'relationship_projection_snapshots',
        'remote_group_memberships',
        'remote_group_pending_welcomes',
        'remote_join_request_admin_receipts',
        'remote_join_requests',
        'remote_lifecycle_operation_replays',
        'remote_lifecycle_recovery_bindings',
        'reset_requests',
        'service_auth_admissions',
        'space_credential_jtis',
        'space_delegation_jtis',
        'subscription_tickets',
        'transitions',
        'welcome_bundles',
        'welcome_deliveries',
        'welcome_dispositions',
        'welcome_shared_group_info'
    ];
    v_clean_slate_views TEXT[] := ARRAY[
        'authorized_space_subscribers',
        'direct_request_effective_budget'
    ];
    -- END GENERATED CLEAN-SLATE SEAL

    -- Infrastructure tables: exact-state checks in section 4, excluded from the semantic
    -- emptiness scan. Clean-slate adds chat.direct_request_budget (reviewed, not generated):
    -- every other sealed clean-slate table is semantic.
    v_infrastructure_tables TEXT[] := ARRAY['protocol_instances', 'event_retention', 'operation_claim_completeness_cutover'];

    v_expected_semantic_tables TEXT[];
    v_expected_all_tables TEXT[];
    v_expected_views TEXT[] := '{}';

    -- Public transport tables scanned for Clean Chat identifiers: (table, id column)
    v_transport_targets TEXT[] := ARRAY[
        ['federation_outbox', 'conversation_id'],
        ['outbound_queue', 'convo_id'],
        ['federation_sync_state', 'convo_id']
    ];
    v_transport_pair TEXT[];
    v_transport_table TEXT;
    v_transport_column TEXT;

    v_rec RECORD;
    v_idx INT := 1;
BEGIN
    -- -------------------------------------------------------------------------
    -- 1. Verify schema and migration ledger existence
    -- -------------------------------------------------------------------------
    IF to_regclass('public._sqlx_migrations') IS NULL THEN
        RAISE EXCEPTION 'preflight failed: public._sqlx_migrations table does not exist';
    END IF;

    IF to_regnamespace('chat') IS NULL THEN
        RAISE EXCEPTION 'preflight failed: chat schema does not exist';
    END IF;

    -- -------------------------------------------------------------------------
    -- 2. Verify migration ledger dirty status and count
    -- -------------------------------------------------------------------------
    SELECT COUNT(*) INTO v_dirty_count
    FROM public._sqlx_migrations
    WHERE success = FALSE;

    IF v_dirty_count IS DISTINCT FROM 0 THEN
        RAISE EXCEPTION 'preflight failed: _sqlx_migrations contains % dirty/unsuccessful migration(s)', v_dirty_count;
    END IF;

    SELECT COUNT(*), MAX(version) INTO v_mig_count, v_max_version
    FROM public._sqlx_migrations;

    IF v_mig_count = 75 AND v_max_version = 20260824000001 THEN
        v_mode := 'pre-cutover';
    ELSIF v_mig_count = 84 AND v_max_version = 20260828000005 THEN
        v_mode := 'post-c855';
    ELSIF v_mig_count = cardinality(v_expected_versions) + cardinality(v_clean_slate_versions)
      AND v_max_version = v_clean_slate_versions[cardinality(v_clean_slate_versions)] THEN
        v_mode := 'clean-slate';
        v_expected_versions := v_expected_versions || v_clean_slate_versions;
        v_expected_descriptions := v_expected_descriptions || v_clean_slate_descriptions;
        v_expected_checksums := v_expected_checksums || v_clean_slate_checksums;
    ELSE
        RAISE EXCEPTION 'preflight failed: unrecognized _sqlx_migrations catalog (count=%, max_version=%; expected count=75 max=20260824000001, count=84 max=20260828000005, or clean-slate count=% max=%)',
            v_mig_count, v_max_version,
            cardinality(v_expected_versions) + cardinality(v_clean_slate_versions),
            v_clean_slate_versions[cardinality(v_clean_slate_versions)];
    END IF;

    -- Verify exact migrations in order
    v_idx := 1;
    FOR v_rec IN
        SELECT version, description, checksum
        FROM public._sqlx_migrations
        ORDER BY version
    LOOP
        IF v_idx > v_mig_count THEN
            RAISE EXCEPTION 'preflight failed: extra migration found in _sqlx_migrations at index %: version=%',
                v_idx, v_rec.version;
        END IF;

        IF v_rec.version IS DISTINCT FROM v_expected_versions[v_idx] THEN
            RAISE EXCEPTION 'preflight failed: migration version mismatch at index %: got %, expected %',
                v_idx, v_rec.version, v_expected_versions[v_idx];
        END IF;

        IF v_rec.description IS DISTINCT FROM v_expected_descriptions[v_idx] THEN
            RAISE EXCEPTION 'preflight failed: migration description mismatch for version %: got %, expected %',
                v_rec.version, v_rec.description, v_expected_descriptions[v_idx];
        END IF;

        IF v_rec.checksum IS DISTINCT FROM decode(v_expected_checksums[v_idx], 'hex') THEN
            RAISE EXCEPTION 'preflight failed: migration checksum mismatch for version %: got %, expected %',
                v_rec.version, encode(v_rec.checksum, 'hex'), v_expected_checksums[v_idx];
        END IF;

        v_idx := v_idx + 1;
    END LOOP;

    IF v_idx - 1 IS DISTINCT FROM v_mig_count THEN
        RAISE EXCEPTION 'preflight failed: migration count mismatch: iterated %, expected %',
            v_idx - 1, v_mig_count;
    END IF;

    -- -------------------------------------------------------------------------
    -- 3. Verify chat schema table catalog
    -- -------------------------------------------------------------------------
    IF v_mode = 'pre-cutover' THEN
        v_expected_semantic_tables := v_base_semantic_tables;
    ELSIF v_mode = 'post-c855' THEN
        v_expected_semantic_tables := array_append(v_base_semantic_tables, 'federation_delivery_receipts');
    ELSE
        v_infrastructure_tables := array_append(v_infrastructure_tables, 'direct_request_budget');
        v_expected_semantic_tables := ARRAY(
            SELECT sealed.relname
            FROM unnest(v_clean_slate_tables) WITH ORDINALITY AS sealed(relname, ordinal)
            WHERE sealed.relname <> ALL (v_infrastructure_tables)
            ORDER BY sealed.ordinal
        );
        v_expected_views := v_clean_slate_views;
    END IF;

    -- All expected tables = infrastructure + semantic tables
    v_expected_all_tables := v_infrastructure_tables || v_expected_semantic_tables;

    -- Check for missing expected tables
    FOREACH v_expected_table IN ARRAY v_expected_all_tables
    LOOP
        IF NOT EXISTS (
            SELECT 1
            FROM pg_catalog.pg_class c
            JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
            WHERE n.nspname = 'chat'
              AND c.relname = v_expected_table
              AND c.relkind = 'r'
        ) THEN
            RAISE EXCEPTION 'preflight failed: missing expected table chat.% in % mode',
                v_expected_table, v_mode;
        END IF;
    END LOOP;

    -- Check for missing expected views (clean-slate seals its views; the other modes have none)
    FOREACH v_expected_table IN ARRAY v_expected_views
    LOOP
        IF NOT EXISTS (
            SELECT 1
            FROM pg_catalog.pg_class c
            JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
            WHERE n.nspname = 'chat'
              AND c.relname = v_expected_table
              AND c.relkind = 'v'
        ) THEN
            RAISE EXCEPTION 'preflight failed: missing expected view chat.% in % mode',
                v_expected_table, v_mode;
        END IF;
    END LOOP;

    -- Check for unexpected extra relations in chat schema (tables, views, matviews, foreign tables, partitioned tables)
    FOR v_rec IN
        SELECT c.relname, c.relkind
        FROM pg_catalog.pg_class c
        JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
        WHERE n.nspname = 'chat'
          AND c.relkind IN ('r', 'p', 'v', 'm', 'f')
    LOOP
        IF NOT ((v_rec.relkind = 'r' AND v_rec.relname = ANY(v_expected_all_tables))
             OR (v_rec.relkind = 'v' AND v_rec.relname = ANY(v_expected_views))) THEN
            RAISE EXCEPTION 'preflight failed: unexpected relation chat.% (relkind=%) in % mode',
                v_rec.relname, v_rec.relkind, v_mode;
        END IF;
    END LOOP;

    -- Verify total table/relation count in chat schema
    SELECT COUNT(*) INTO v_table_count
    FROM pg_catalog.pg_class c
    JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
    WHERE n.nspname = 'chat'
      AND c.relkind IN ('r', 'p', 'v', 'm', 'f');

    IF v_table_count IS DISTINCT FROM cardinality(v_expected_all_tables) + cardinality(v_expected_views) THEN
        RAISE EXCEPTION 'preflight failed: chat schema table count mismatch in % mode: got %, expected %',
            v_mode, v_table_count, cardinality(v_expected_all_tables) + cardinality(v_expected_views);
    END IF;

    -- -------------------------------------------------------------------------
    -- 4. Verify infrastructure tables
    -- -------------------------------------------------------------------------
    -- 4a. chat.protocol_instances
    SELECT COUNT(*) INTO v_row_count FROM chat.protocol_instances;
    IF v_row_count IS DISTINCT FROM 1 THEN
        RAISE EXCEPTION 'preflight failed: chat.protocol_instances must contain exactly 1 row, found %', v_row_count;
    END IF;

    SELECT singleton, protocol_version, protocol_instance_id
    INTO v_singleton, v_protocol_version, v_protocol_instance_id
    FROM chat.protocol_instances;

    IF v_singleton IS DISTINCT FROM TRUE THEN
        RAISE EXCEPTION 'preflight failed: chat.protocol_instances singleton column must be TRUE';
    END IF;

    IF v_protocol_version IS DISTINCT FROM '1' THEN
        RAISE EXCEPTION 'preflight failed: chat.protocol_instances protocol_version must be ''1'', got %', v_protocol_version;
    END IF;

    IF v_protocol_instance_id IS NULL OR v_protocol_instance_id::TEXT !~ v_uuid_pattern THEN
        RAISE EXCEPTION 'preflight failed: chat.protocol_instances protocol_instance_id must be a valid lowercase UUIDv4, got %',
            v_protocol_instance_id;
    END IF;

    -- 4b. chat.event_retention
    SELECT COUNT(*) INTO v_row_count FROM chat.event_retention;
    IF v_row_count IS DISTINCT FROM 1 THEN
        RAISE EXCEPTION 'preflight failed: chat.event_retention must contain exactly 1 row, found %', v_row_count;
    END IF;

    SELECT protocol_instance_id, retained_floor
    INTO v_retention_instance_id, v_retained_floor
    FROM chat.event_retention;

    IF v_retention_instance_id IS DISTINCT FROM v_protocol_instance_id THEN
        RAISE EXCEPTION 'preflight failed: chat.event_retention protocol_instance_id (%) does not match chat.protocol_instances singleton (%)',
            v_retention_instance_id, v_protocol_instance_id;
    END IF;

    IF v_retained_floor IS DISTINCT FROM 0 THEN
        RAISE EXCEPTION 'preflight failed: chat.event_retention retained_floor must be 0, got %', v_retained_floor;
    END IF;

    -- 4c. chat.operation_claim_completeness_cutover
    SELECT COUNT(*) INTO v_row_count FROM chat.operation_claim_completeness_cutover;
    IF v_row_count IS DISTINCT FROM 1 THEN
        RAISE EXCEPTION 'preflight failed: chat.operation_claim_completeness_cutover must contain exactly 1 row, found %', v_row_count;
    END IF;

    SELECT singleton, legacy_receipt_count
    INTO v_singleton, v_completeness_count
    FROM chat.operation_claim_completeness_cutover;

    IF v_singleton IS DISTINCT FROM TRUE THEN
        RAISE EXCEPTION 'preflight failed: chat.operation_claim_completeness_cutover singleton column must be TRUE';
    END IF;

    IF v_completeness_count IS DISTINCT FROM 0 THEN
        RAISE EXCEPTION 'preflight failed: chat.operation_claim_completeness_cutover legacy_receipt_count must be 0, got %', v_completeness_count;
    END IF;

    -- 4d. chat.direct_request_budget (clean-slate only)
    IF v_mode = 'clean-slate' THEN
        SELECT COUNT(*) INTO v_row_count FROM chat.direct_request_budget;
        IF v_row_count IS DISTINCT FROM 1 THEN
            RAISE EXCEPTION 'preflight failed: chat.direct_request_budget must contain exactly 1 row, found %', v_row_count;
        END IF;

        SELECT singleton, pending_bytes, retained_bytes
        INTO v_singleton, v_pending_bytes, v_retained_bytes
        FROM chat.direct_request_budget;

        IF v_singleton IS DISTINCT FROM TRUE THEN
            RAISE EXCEPTION 'preflight failed: chat.direct_request_budget singleton column must be TRUE';
        END IF;

        IF v_pending_bytes IS DISTINCT FROM 0 OR v_retained_bytes IS DISTINCT FROM 0 THEN
            RAISE EXCEPTION 'preflight failed: chat.direct_request_budget must be zero (pending_bytes=%, retained_bytes=%)',
                v_pending_bytes, v_retained_bytes;
        END IF;
    END IF;

    -- -------------------------------------------------------------------------
    -- 5. Verify every semantic chat table is completely empty (zero rows)
    -- -------------------------------------------------------------------------
    FOREACH v_semantic_table IN ARRAY v_expected_semantic_tables
    LOOP
        EXECUTE format('SELECT COUNT(*) FROM chat.%I', v_semantic_table) INTO v_row_count;
        IF v_row_count IS DISTINCT FROM 0 THEN
            RAISE EXCEPTION 'preflight failed: semantic table chat.% is dirty (% row(s) found)',
                v_semantic_table, v_row_count;
        END IF;
    END LOOP;

    -- -------------------------------------------------------------------------
    -- 6. Verify public transport and federation tables contain zero Clean Chat UUIDv4 rows
    -- -------------------------------------------------------------------------
    FOREACH v_transport_pair SLICE 1 IN ARRAY v_transport_targets
    LOOP
        v_transport_table := v_transport_pair[1];
        v_transport_column := v_transport_pair[2];

        -- 1. Table existence and relation kind in public schema via pg_catalog
        IF NOT EXISTS (
            SELECT 1
            FROM pg_catalog.pg_class c
            JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
            WHERE n.nspname = 'public'
              AND c.relname = v_transport_table
              AND c.relkind IN ('r', 'p', 'v', 'm', 'f')
        ) THEN
            RAISE EXCEPTION 'preflight failed: required public transport table public.% is missing in % mode',
                v_transport_table, v_mode;
        END IF;

        -- 2. Identifier column existence and text-compatible data type via pg_catalog
        SELECT t.typname INTO v_col_type
        FROM pg_catalog.pg_attribute a
        JOIN pg_catalog.pg_class c ON a.attrelid = c.oid
        JOIN pg_catalog.pg_namespace n ON c.relnamespace = n.oid
        JOIN pg_catalog.pg_type t ON a.atttypid = t.oid
        WHERE n.nspname = 'public'
          AND c.relname = v_transport_table
          AND a.attname = v_transport_column
          AND a.attnum > 0
          AND NOT a.attisdropped;

        IF v_col_type IS NULL THEN
            RAISE EXCEPTION 'preflight failed: required identifier column %.% is missing in % mode',
                v_transport_table, v_transport_column, v_mode;
        END IF;

        IF v_col_type NOT IN ('text', 'varchar', 'bpchar', 'name') THEN
            RAISE EXCEPTION 'preflight failed: column %.% in public.% is not text-compatible (type=%)',
                v_transport_table, v_transport_column, v_transport_table, v_col_type;
        END IF;

        -- 3. Execute scan for Clean Chat UUIDv4 rows
        EXECUTE format(
            'SELECT COUNT(*) FROM public.%I WHERE %I ~ $1',
            v_transport_table, v_transport_column
        ) INTO v_row_count USING v_uuid_pattern;

        IF v_row_count IS DISTINCT FROM 0 THEN
            RAISE EXCEPTION 'preflight failed: public.% contains % Clean Chat UUIDv4 row(s)',
                v_transport_table, v_row_count;
        END IF;
    END LOOP;

    RAISE NOTICE 'preflight passed: clean chat zero-state verified in % mode', v_mode;
END;
$assert_clean_chat_empty$;
