/* Return codes of the six oxi_tls12_* functions, in the order oxicrypt.h
 * documents, and their outputs (RFC 7627 §4, RFC 5246 §6.3).
 *
 * In a child process before oxi_init, for each function: a NULL pointer
 * returns NullPointer = 10 and an output over an input returns
 * InvalidInput = 5, before the module state; a valid call, a zero length,
 * a NULL pointer with zero length, a zero-length input at the output's
 * address, a pre-master secret of 13 bytes and a key block of 257 bytes
 * each return NotOperational = 1, so the state comes before the length.
 *
 * In one child process for each restricting profile (1, CNSA 2.0; 2,
 * CNSA 1.0; 3, Migration), each of which admits no TLS 1.2 service, the
 * same calls return the same codes with AlgorithmRestricted = 6 in place
 * of 1, so the profile comes before the length.
 *
 * Under profile 0, for each function:
 *   - each pointer passed NULL returns 10, and a range that runs past the
 *     top of the address space, or a length above SIZE_MAX / 2, returns 5
 *     at its position; for each pair of adjacent pointers, the first NULL
 *     with the second past the top returns 10, and the first past the top
 *     with the second NULL returns 5;
 *   - the output sharing its last byte with an input's first, its first
 *     byte with an input's last, and the output at an input's address,
 *     for each input, return 5; an output over an input with a later
 *     pointer NULL returns 10;
 *   - a zero length returns 5, also with the pointer beside it NULL and
 *     with a zero-length input at the output's address; a pre-master secret
 *     of 13 bytes returns 5, and a key block of 257 bytes returns
 *     OutputTooLong = 12;
 *   - for each hash, six cases: the first case of the 64-byte and of the
 *     128-byte group of the NIST ACVP sample vectors for TLS-v1.2 / KDF /
 *     RFC7627, each from a 48-byte pre-master secret, and four vectors
 *     computed by an implementation that shares no code with the module,
 *     from pre-master secrets of 1, 14, 48 and 129 bytes, each with a
 *     256-byte key block. The extended master secret returns 0 and writes
 *     exactly the expected master secret, compared over its 48 bytes, from
 *     every pre-master secret but the 1-byte one, for which it returns 5
 *     and writes nothing. Key expansion from each case's master secret
 *     returns 0 and writes exactly the expected key block, compared over its
 *     full length, and key blocks of 1 and 255 bytes from the four
 *     256-byte cases equal their first 1 and 255 bytes.
 *
 * Every buffer of a refusal lies in one region, filled before the call and
 * compared whole after it, so the output, and the 16 bytes on each side of
 * it, hold the fill after every refusal. Each function driven prints
 * row=<name> in the parent and state_row=<state>:<name> in each child; the
 * Makefile compares them with the oxi_tls12_* functions oxicrypt.h
 * declares, and check-tls12-vectors.py compares each vector define below
 * with the slot it names.
 *
 * Built with OXICRYPT_EXPECT_SONAME defined (the Makefile's dynamic link),
 * the library that defines the functions must be named, and record the
 * SONAME, liboxicrypt_ffi.so.4.
 *
 * Not produced here: NotOperational = 1 from a module that leaves the
 * operational state during the call. The library's unit test
 * tls12_copy_refused_zeroes_output covers a copy refused for that reason,
 * by a refusal injected into the copy. The absence of allocation on a
 * refusal is counted by its unit test tls12_refusals_allocate_nothing. The
 * Error state is test_integrity_unsigned's.
 */

#define _GNU_SOURCE
#include "oxicrypt.h"
#include <dlfcn.h>
#include <link.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

#define FILL 0xA5
#define GUARD 16
#define EXPECTED_SONAME "liboxicrypt_ffi.so.4"

/* vendor/nist/acvp-server/gen-val/json-files/TLS-v1.2-KDF-RFC7627/kat-slice.json */
#define ACVP_1_PRE_MASTER_SECRET "75BF0F2B5C2058813C4BF66EAE416C57CC05B7F7D631BC2400FE4372B2271C8D94947B0E380387D3B4DAC40F269DEB9D"
#define ACVP_1_SESSION_HASH "15D4A2221A31EBD09626E539A1E136811BBD039353019DEC59948B3C1865BCD8"
#define ACVP_1_CLIENT_RANDOM "4A36795A5147CE96F33B1D2EF5DB049B7EA8F8F5D0C2E7D8CB8FEC513AFEBBFD"
#define ACVP_1_SERVER_RANDOM "5E703DA483A30B7FE0E7DEC61E7FB242D8A1552352C915A794CA8204D855EBC9"
#define ACVP_1_MASTER_SECRET "4EC38663D2CEFE30EDA0F30957649953A5437D37CDBC409408DA44F30BD8D9F280E07EE55233AFA69E1C90D8A24239E3"
#define ACVP_1_KEY_BLOCK "B75C260AB116592109AA4D11593AD9FFE9845D6B3CB2441FD5D932C649CD89DACA41B39E487C6B2BA0BA9DE993FE56B9ACFF6E9BFBFE16D9FD076204D6FBA2E4"
#define ACVP_21_PRE_MASTER_SECRET "FD4D86F4DF8B6A9128094E17342F52F27980824041F37979E4629E1BEA18EFA2F21A92D697C631840969AA47C3E0BFA0"
#define ACVP_21_SESSION_HASH "68703B041BD72D01CEAD43CE6F47F52BF3F08313B059F0E554DBE66384A44CB001C828B7CE49FB5C015024CC3CB4D1FA"
#define ACVP_21_CLIENT_RANDOM "AA50BF0F3683D59F6D3358E1C1A2550AD9EEA0CBDC565FF6139AC8E2A72E89A2"
#define ACVP_21_SERVER_RANDOM "360364450C08C1554A87AF98AE10FD3E6002D1ED6E79335B63114854890DF07F"
#define ACVP_21_MASTER_SECRET "9896D185855AFE89B7E8ACA2FA2E9AFCD506001AE4CD8053C04FCC0130D538C5ADEADA744F14DEBB8DE08F8D64081218"
#define ACVP_21_KEY_BLOCK "0572ED739A964EAC717576D2336D16444FFE23560F6D73C14D40ED26BA71AC95CC0883F2FD7DA934813B995ACE9C47E49E44FB61ECD948AA175D93F975EC8485"
#define ACVP_41_PRE_MASTER_SECRET "23ED8D37364E6D584D48D826387D6B57CAFC34F75E4AC8C7195ACFBE0AEA34BD95B1F5A007E51B36B292988A40EEEF43"
#define ACVP_41_SESSION_HASH "71F3DE482AE4082C63ABB8DD1C164CB224FF875F52A3093C5D032B465B8126DB39E2238151B19CEBE56E797834B01A1F01BA344EC179D495742FFAC6D0EE9BDD"
#define ACVP_41_CLIENT_RANDOM "5D15D9463D2F1E7A235CC50D349E8D9D64851CD66FF85216F3BB5EB228E63FF1"
#define ACVP_41_SERVER_RANDOM "3DAD7D2F94ADC2E32C64BE3FBB8C80830F8D3CBF8A0623915372D6A11F603215"
#define ACVP_41_MASTER_SECRET "E0EB764030B674DBA6ED7AB7E758958F7837EF6423F7F398697B66AD00B014E7ACF28A9E30CB21ED68E2E076B1828653"
#define ACVP_41_KEY_BLOCK "9BBE1DB17F50DCF88D7F933E69D82E93380B8C66EB8BD55A98BD9BE022D1BE93FB08FF025C48F9DB6CA085676F28CD451F3694A8B8AB7D981CF4687595691A63"
#define ACVP_61_PRE_MASTER_SECRET "5435419F9E7DAF17B023FCBB4C7B5121BE00330ED2C0796D9F952514D739B3687BBB73441C3518F544371EC359DC4352"
#define ACVP_61_SESSION_HASH "2BFFF6A764C088906CBF6FF8F3FA7617C135655E4AEB3DAE2D6575A64A3F33C0"
#define ACVP_61_CLIENT_RANDOM "B78500B41DB9D274505C42472886BC7AB152D9107D9D4DEBAC18B6F4DA126B43"
#define ACVP_61_SERVER_RANDOM "EAF7FAFD2166C20F01E4D670EBEA0E36B75B41D2AA074E5E60CC5B53F206BF3E"
#define ACVP_61_MASTER_SECRET "80DB6CDFF2EEF66118DCC1391B3D47F2B0F531BC3F4115C19212AEBDA2433CA2F9EDB122610A112657B93EBBDC9E282F"
#define ACVP_61_KEY_BLOCK "40F595C4CF3CF1E7A5EA25F8161210C72CFE05AA667DFED575A4D9059EC999D2B413938447B487B08788C134499C8C0009C4A4FA32103138600C94152780626300EE0377B8EC6E216679DE762EB462396190CDD6E084302CA5FBD8EA7FD61A5DCB9FD4DD0A8EB982D173FFA3EEC3A4F8DB34D98641BF8DA9317A064D3496743F"
#define ACVP_81_PRE_MASTER_SECRET "6F06FDC0897B5239950CCABD05879FE18494F4B8C070EC5DFBCF86B35D67F00C8ED640F172C9ADFAC930896EB009CE09"
#define ACVP_81_SESSION_HASH "C97C8A76AF0603A80A8308D7932900E55F3B450A6024D1E441D1D0B95290441905106F1981530EFF83F7D7008B1D2496"
#define ACVP_81_CLIENT_RANDOM "5ACA21CAB5AA85C0102E7D45199BF4D2B97896B22EA6DB53C6B6B46C7B6F7541"
#define ACVP_81_SERVER_RANDOM "31FC000AE7BA5F46C48363EE82DC4C8B11575462FB40634931F2BFD5951F5A55"
#define ACVP_81_MASTER_SECRET "BEEE798A6EFA76673D918BD05CF9134A90E3720451D2312BED15393892C11D96131F02A796400FC01056511D60568F19"
#define ACVP_81_KEY_BLOCK "CC6D7DFD600CBAE5E4633899987965B2D84B30A647A8396A54BD0AB216E1661285C35636899C48D27751E50629778672D80591A27BF5B58BA38BAD58854245117940D3448CC634CD45013E84276776C87B7FBA11198C79823C4286BBA9DD3770EEB020336FF2C93B623A7C7553C4E55B76E5EFDD4D284049C4A52770E7F19390"
#define ACVP_101_PRE_MASTER_SECRET "945A2307DD1AB46B1F451DE821872A625F3A321E65B052E7F64313FA98651B66B7179688817FF622E0BAFF3E1609E0BC"
#define ACVP_101_SESSION_HASH "37AFF474629A35BD4E85FC05E6222AF216D059EFD584DEEFC2B7CAB491211CF8C3EF65F9462C45D548CEF50E5D1E20BBEFC1544FEC2E139DA83BA0A86F7D8C43"
#define ACVP_101_CLIENT_RANDOM "FA4E54307FD3D396FBBD0843CE5315757C59F970306E5B69F03B303332F46B24"
#define ACVP_101_SERVER_RANDOM "15C0BB5C5F9CF8AD1BF3E0A15EED1EDCC4DD558EA97D31EFC2E39D6584B14D2F"
#define ACVP_101_MASTER_SECRET "6877E2DD681256177E77283705B161014589F3690F45B41BA74C22D7EC8A7EC8D7F9B0D53B6E90AE868123467A276BD1"
#define ACVP_101_KEY_BLOCK "9A18D5071FB93238223D22755A43EB74523970B155C023648D78EE2AAA468F0A6F688C5EF5DCCDB564433C7CBFD125CA292B4112EFF3C6E86C7BD2E858947609DCDE00C136B1CBA58070E0FEAC0604BAE1841495609F0999068E78AFCF49E10C327F50B61B4D821F91E0D2E9CD37F9EC5C59A3F26F91D2022778E2DB0950FA24"

/* crates/oxicrypt-tls-kdf/tests/data/tls12_kdf_vectors.json */
#define INDEPENDENT_SHA256_PMS48_PRE_MASTER_SECRET "daeddb1df7eae4f9c870bac6cc4568b14580a12a871dbc9018333d0c1779fe5bc361fd7eabd7dde5f14ce5b25ec59ef7"
#define INDEPENDENT_SHA256_PMS48_SESSION_HASH "6b231aaee3a61a43cfc341359f9c240ad7eb22c4a714a9ec9619829aa10f61bd"
#define INDEPENDENT_SHA256_PMS48_CLIENT_RANDOM "7e7d8cd31e8ecfd5a43b59d6339de5818097e80f4c3ed0fe2c293f3f6095f81d"
#define INDEPENDENT_SHA256_PMS48_SERVER_RANDOM "c90a016045c81457def974d6f9b20a71e4c0437530de0703009c1cab6a5d5998"
#define INDEPENDENT_SHA256_PMS48_MASTER_SECRET "2970973af7f2e0cf1c94b73053d11dc5a93b7debdade28581212e8c93bdd3b28c70687c8a2077b8fbb85dfed97bcb699"
#define INDEPENDENT_SHA256_PMS48_KEY_BLOCK "fa880662b09388535cd8ed2b701057c6e9ac4a100e1d1f3f5f4df6082a7a6b046fff670f61fb2d8bc8b16a70f175175c9bc9568a5415d7d51f5c4b8e2cf6e34f7582344db3866ff230e99bccf43044dda2930846aa469b46620c4a72d92443899279caa6dfab7028ed3870a7d44ba4e66075011081ec43406c7e1fc14bfd85d3a80d1d4d5c4e056a0227c2f1cb5f6f2e5bd3e9a61a83ecc9f03a06fb149f112432ef0ad1df955aa25e0f274d93250c6bb46c869b73444bfc94bf478ee0cfa967c47cbb6a7b6e53a833bea631bcd02e8308c95cbdb36c299be051a38930bcae88b08fe6a86ec78766732f91bd5ffc46c6da33aa7ec63bd3284a2419a526208fe4"
#define INDEPENDENT_SHA384_PMS48_PRE_MASTER_SECRET "fb95fde611ed194f831c1c784a0f5aa57fb064623cb586e4d50bd005d0d774bdcc2c1f3d94aa31125cc9dc1ce4ca020e"
#define INDEPENDENT_SHA384_PMS48_SESSION_HASH "e61fa517ce67728eb4a06f8e702a254333dd4e9e8d47abdba163718e525d3c072c1b7fea0df030e6c946ae32dbd16241"
#define INDEPENDENT_SHA384_PMS48_CLIENT_RANDOM "e77d1fc943fb8ddc2f5ee131e0b7357d5c3cb900033103de9496ae1426dcad5b"
#define INDEPENDENT_SHA384_PMS48_SERVER_RANDOM "cfc0bcbef370dac813c0c8e68b48e3765b6626a5f5bce932c74748b1e71cb793"
#define INDEPENDENT_SHA384_PMS48_MASTER_SECRET "4feb26c1efb72e59e5546656167e7f730ea975b7e1d4b64a0ffa1b6b418c87bcafb7141e05507022ac1d159df6e7521b"
#define INDEPENDENT_SHA384_PMS48_KEY_BLOCK "b1353ddde06a99b172123417c9d71d534a466b94532f851e797de8b4e0bfa5b057e6dfc3305d0bdf290d533943e545f833400ed689407f6f4f6fd945ba5aba3a53ca9d0006662263616e8370e6312aac34cfd2b492f5fd3c20ea206c9d817e23043a5dfec6ce9efdbfd1fe5945cfe1b0b33548ac37dd982b592e4da17503b15afedd4e3a241da54a9ead4ec6ed813b737a5eb1e7da4609a514eac9ecdda38c6d5d62eed86e9ddb5487015e02f9b1fe1142390ff5307ede37762c3fd9eac01f829799de34691623e8fef8202933130d20e89a027e439a8ca472f764db899725161a1fb3bd745e47d4d76baa2c01f315e097720b7ecf372dddbd903b7f39854dd4"
#define INDEPENDENT_SHA512_PMS48_PRE_MASTER_SECRET "f9de94e2cd6e832a48991fa9d9a728dfc064de088ffbe7a6cee4822cc37cbc91fd30b1a0009da27dd430cbb0129b94b0"
#define INDEPENDENT_SHA512_PMS48_SESSION_HASH "3cd48301b548faf988259f53a357e2f1f562b87f3fe1f7da611b62107264561cee268ab5d05c783fb75218a84d1012d6b3178f6d0a2c06dc77d3b565042feb72"
#define INDEPENDENT_SHA512_PMS48_CLIENT_RANDOM "1c27011ec775878ca0981becc116d76037493e9f61a5550bbe69ebbeaa8c1a10"
#define INDEPENDENT_SHA512_PMS48_SERVER_RANDOM "ffb25c76a4fc56db0a94e913460dc55f947dbe6b1c769c5a1b6d55b20954772f"
#define INDEPENDENT_SHA512_PMS48_MASTER_SECRET "348769ebb95b14c59fdb7401d5b4f159d29caf7ec04caa11074ea945cc112963f426511917931a5f53884b6362fbf20b"
#define INDEPENDENT_SHA512_PMS48_KEY_BLOCK "bac2ebd7b7230d62baded7bcd72f52cf4e653c3787a72b9e347fce6e2e025c26e5698ebd2db5653917412572095b6b873b38d7f01833f13b7a8cd0679d724ee3a64119119cf330e05f34164091d8e3cf1f74a65ebe6444f7baa85fd7b72e4dd88039a4ef7b011a98d94c67a8dd61ba1d6f8e607e8a860930468df1016c7f212a192b93bb6efeec84dd4867438b39179197cc0424aeca625a734d085e24e39dfb0a50f8388eb27a869b68aca39a2c8247098e59dbbaa295d443d1a7a3e8102e0542473340f94394ebe45589f477fd424664128621b8940afa3b2b3136952c34c8e027397c793be2350e88adaf292b89a9fae99d5a772d53029d7ea55c0eaa64b4"
#define INDEPENDENT_SHA256_PMS1_PRE_MASTER_SECRET "a3"
#define INDEPENDENT_SHA256_PMS1_SESSION_HASH "26b5840a47a8dd99f0cd20675a425d597901cba6d8bf7f5524ed501689c7ebf4"
#define INDEPENDENT_SHA256_PMS1_CLIENT_RANDOM "86b965bb5625782ab33dff6fd28cfa6f4c2e0bde222ac330e60974c072f50432"
#define INDEPENDENT_SHA256_PMS1_SERVER_RANDOM "6f49c0bac1435bb03670fb9a8a68d38676e996b13a2b6246350ba34256f867e2"
#define INDEPENDENT_SHA256_PMS1_MASTER_SECRET "10a9df6fffe2ecf2c05bd074e0851fc6c000a5ceebebcc952d139a184bc48f4de9a22604c108fa30b2f3a0eabfa19da2"
#define INDEPENDENT_SHA256_PMS1_KEY_BLOCK "ab9ff2310fabb164716fe5e7b2c17f83375574d5dddabb84eaa3053dd3314d4b133cfd7ef8cf78ac774d56991124bf58d6967d20ee3d71bfb40d0a9d7f830cae81af89e04b005ae5555dbd30c48105896584757043c373ed27345e90efb11b9e51a6327390fee753d1271a223647d43b140c074ee37b60bde8ab25035b10389d785709e388a4131d9d4bd9e706b86429e26f2fb134ff13cb9439c2cbea79a6973645e9d9850354a491ebb7cbc07bb522147bd7e60e9d4ae2c543dad1a306e0eca914fee5fa7daea70d0fb84e4463615efa5b26d930a087d79dc70c2870130645082cfe220526ff5d113419c512210b558d9c03a601403f4df67759bc1ecdd565"
#define INDEPENDENT_SHA256_PMS129_PRE_MASTER_SECRET "77f651c722435d96e53442d512b6d9952b2ca14516c3b8c59788c517db595017fc2550624d797d0f80ea0431d635909e7e57ac9650dadfa7ea9fefd9f1198adb9e6c7db4ea36967134698548888369dd032aac07cbfb39498a58547c2183211934d7d68d4dd0f8fc909265b161a0dd27f6ed8f5cc9875bfcd2e4462e4627ccaad7"
#define INDEPENDENT_SHA256_PMS129_SESSION_HASH "f84120449d5e0ffd45a0e892b0fcc22c3f022878bc837db6d8d9a07ecc333368"
#define INDEPENDENT_SHA256_PMS129_CLIENT_RANDOM "066b2b7d4d0ec349685069d95fb29a3a03668a6d26b4ef433e0705be55d0275d"
#define INDEPENDENT_SHA256_PMS129_SERVER_RANDOM "2cd0aa6b9510b706b71f8b75113a67c6c9e21f80ee673e18f4ad6183d10e3865"
#define INDEPENDENT_SHA256_PMS129_MASTER_SECRET "757afe8162977687fa35e580fa1f682b511c58ccf50af1ba924fac184e06dc175b3c99e35ee9bb37de1e150a05f2cbf7"
#define INDEPENDENT_SHA256_PMS129_KEY_BLOCK "c0bb26f26b340cca1103826d531260afdaefc27a5af6ab25258db345351a36b184bb9286a508494328e9ddc563285139935cc9697bccea7383b75173b09d2807132856413c9c393c206607aad1c31993d07dd5d68c911e0ea0cec51301002e6c709fc4f0968632fe31240c16eedb8b757fc01ec984cd3a18a478ec44cb30d4ef63ce786eb315e04f31f4a458fdc2971b5c9f3a317552a1baed74164519ce722b98fecb57f3e708093126599729da2d5c558a8d64696fbd8b49a614b2e4c7bd1cd6b7dc067110153cf146f709c5ba8e6863844463c4dab22241936861aa79da8f69d49e7f22cd840dc35f968b205c2273e96bfae34f159fca741091ff882aa354"
#define INDEPENDENT_SHA384_PMS1_PRE_MASTER_SECRET "f5"
#define INDEPENDENT_SHA384_PMS1_SESSION_HASH "3862617260544775f4f27339f2d812b21d5e4027979864d1882f6b4d6a6a9477875b7d3853b0571a9f6a832ed477fa95"
#define INDEPENDENT_SHA384_PMS1_CLIENT_RANDOM "07ec69d61f2c8dc1aa1c60b6474fb6815989f88a44001f15e71ba30e22a3d3d6"
#define INDEPENDENT_SHA384_PMS1_SERVER_RANDOM "d50ecc33a0a22a533d88201e047499ec9df5efdddff647c8e1c23075fcaf0208"
#define INDEPENDENT_SHA384_PMS1_MASTER_SECRET "f7d49f0c946c034a02343a4c9f52d2a50749636b270136ebc30c43ff580673014aba9c45af7849acea60f18ab9dbf63a"
#define INDEPENDENT_SHA384_PMS1_KEY_BLOCK "50a4602cdb1673415b2bf9770196155866839b825fa3b7798cba5112a42244734d13aafabe8bffb6244b300d76a18c2aa31be80c301753b39c45a35feb010cfd25712991086cf7edba7c63929854505e0f13bd1397a6d8eef5dc8b206d3211dce7d2733a46f2036cd782699ece1be5945c66fb9e3ef839ed2d08f189c0408fbd8fab790b3d4b84331b8cd538fd5aa92424678244f05c6ebc2031c3aeb64e121680c41b930e69e354af48a9c773ed5d7633084f5ff059314198b75ebe404bb1aff2dbdf7cf1ce6a223b959dd5b73202c8a459dc0d16a92c56a2134b2cc5050b7ff4ea1776014d60b4b7e6c3de0947ac3c973577df7be6f2075293fa8f77d44e12"
#define INDEPENDENT_SHA384_PMS129_PRE_MASTER_SECRET "67ea39b3784e572024bda47bf8acf5978949d5a4a00f2de917bdb611f568802cfb73b9641a8db011ab78c97a83f30a89d93630d53c3db2236a6a3c5fbec84ca7bc41ec1d48ec418eeb29dff251f80e6555c4b5cdacefce278b7327eef2506e4a86307f607c06f345794b120e1de77178dd5159f84ab7078be572e03fa5fb6dedaa"
#define INDEPENDENT_SHA384_PMS129_SESSION_HASH "e1996ba5669fd551044c5dab1e8f0d207ce5f68d2c3607e42aea5dccda92a44a4f0905327fb13791ff5432efe004b717"
#define INDEPENDENT_SHA384_PMS129_CLIENT_RANDOM "0bfae6622654608c4b4ebd78318c585d8b01c66ba090b44e42dd571ffd35ad6a"
#define INDEPENDENT_SHA384_PMS129_SERVER_RANDOM "3ca20902cc2eb448af9f1d38e688399c2d5c1394f4be720841f34d73ea7a3b27"
#define INDEPENDENT_SHA384_PMS129_MASTER_SECRET "91be7e391e49b8bf53a140a61e3a87c6d48aba816c542d7b21be290be6e4004b760d5dfb385be25599237270a23d91cd"
#define INDEPENDENT_SHA384_PMS129_KEY_BLOCK "1b33e53abf1df553af3d30685dc2dca5171793fd721a300d43be4c34a9bec5352e21005a86b6cc7c8eb242c29676dfe21cb59b59874ac46ba4c94d5e23caa0bca30d7ac96df69359ce23df8f08359fe37cb14c37b83da2277e1e48c14f13964a18d9c142a2cdda916b1436a0facf29514db75326057f1fb3565b72a3f6c7439631f8cd640718fcd950cb5c62e45593ab228219ea95a3cd87d726aca93bb4187251cb6b965ba754a9df92bc26612dd36235f8a0fb1f958db093e5d257a5079e41e7e36fd5336683181abd2e1e380f65bc8a058af782bea46b2c37a9756508bcdb476a58724de69e5feda0b470c25e782edef56ab912c850bbb66015dc0b84f33c"
#define INDEPENDENT_SHA512_PMS1_PRE_MASTER_SECRET "11"
#define INDEPENDENT_SHA512_PMS1_SESSION_HASH "3e1283b00f5cd5fac0b8f9d77a99e3937bf1f5c511b8c156b5ed907e3f70e4aa64850a673168af58bf369df35be131143919754a775f56522d02eef770adb27b"
#define INDEPENDENT_SHA512_PMS1_CLIENT_RANDOM "41d2ecb9958dc95e8f248c7dae6bf0e26d6eb7a4a9302720995898a3e648dc7c"
#define INDEPENDENT_SHA512_PMS1_SERVER_RANDOM "10f7fb740651bfab7b8e9eebf75e54a3dba185b4cbedab1db18cca3b2f53ab26"
#define INDEPENDENT_SHA512_PMS1_MASTER_SECRET "771daeda9c9dc5b065e4dff169873e161e356c1135ed02bbc80d669d0df98b56d3bbc7c36bea1e5bca81079c2b1e965d"
#define INDEPENDENT_SHA512_PMS1_KEY_BLOCK "d6321edbd6588ebfe0564cd5437c3238947912aab9508d85cfc03f3ea8e9a5b0dba55bded7d1030f48d16941e29e1122377fbe2f67444cab36c00a7e60e76701941eb73e9df9f8d1523385cff53684509764a7019a673ed7605b79874b8afe072c7e0bad8a6457e383ab31d926d5ca8d17727e129c5db23114732414247fe9e06f026151dcbfb2ebcdfa460f4ded8546bb7321b91386d9e6f968651edafbd583ec60c9784c26232ee29e5b66eb97032446944a400e92de1b676c5c7c908a4fc4534a2b01697bfbb67eda6c347a5af98d49ea590be7524332fa1c39469a4fd325ebc4b4af8e12b64e019f9dc6c758d03e11e1b4732d3be181b6dc774084ba916f"
#define INDEPENDENT_SHA512_PMS129_PRE_MASTER_SECRET "2932c1d221259d35070e8f05c4ce1f49015a40cc01339aded2271cd6364ca3fb1c1d6ea62e2cfe46dd0cd1444d9f8f9ffcff04b6cee426a35e42789673db0ac8d37ed1cbf34b18d968053389d3cb3ea72a52977188ffb35860925b69ab7a0e728b94e96ffb7a951f38c5e2610067ba7369e32e642cfbe90c90ce83a51d5fa30fdf"
#define INDEPENDENT_SHA512_PMS129_SESSION_HASH "80b665e39dd4d704665a6389fda4bb310782b9d1a75267156afea4476e33ec8d1c5db61b618006871dfdccea501d8b8c5d470bc6a5d7439ca4708317aafbd5a1"
#define INDEPENDENT_SHA512_PMS129_CLIENT_RANDOM "beb237ead9c5a9103064c1fd923ec73ed80fb698a969a503253da2c962313c9e"
#define INDEPENDENT_SHA512_PMS129_SERVER_RANDOM "62271363f82af0a7393e73a3f2768a84e60d52be8b26963e6cda82e675d9c16a"
#define INDEPENDENT_SHA512_PMS129_MASTER_SECRET "4419b01fac0d018456c667378487a6b2098660180699e9eeff718d1c7dfd317a22e3bfa22ddd79506400914e68dd388f"
#define INDEPENDENT_SHA512_PMS129_KEY_BLOCK "7e7f6652cc56f0ca5f3577da835dfc60dbe7c2c77dc9149129ae87035e14facafe18281b945ee9162539bef95f35fb4d0cdf42ea759e0c58525ad79730db5ca4066c9610fcf67998524a22f14f1e84c39248235109880a5e228bf2a5202bfb8852ba541c142d92069cc0c8e7e8671b2d35a17346b8b3e4b59e9aadb848092d834ba6fff12644e13db37aa905987de9c9f89946ff123aee9cbc92a6e391f838ac3613d32854c1b5d5cfe09c84d07a2174d3358fdc6a4ac8abe85f12287da11284b312305b31eb2c0b7720db9b48255523fa5726402d6b1461b0c15fb3ace9ab206a91a4f93ad22d5853f023a31c41ba3cba9e31bd21f3f3f0c42836f913cdede2"
#define INDEPENDENT_SHA256_PMS14_PRE_MASTER_SECRET "d4bf8ecf59eb761cd34a2ed1dd6a"
#define INDEPENDENT_SHA256_PMS14_SESSION_HASH "d6e7987378a4875e694f1609030998d82a0e0a3acdb9c5a3a512208afabe7116"
#define INDEPENDENT_SHA256_PMS14_CLIENT_RANDOM "7dd3cfca089125af33c8608d42b66b098ad9b6f04c0d844f42bc024099c74918"
#define INDEPENDENT_SHA256_PMS14_SERVER_RANDOM "02873668d9f2789b352ddd570316c103477c9ac7ae336ff72eb514864590d240"
#define INDEPENDENT_SHA256_PMS14_MASTER_SECRET "f1c0452e598a2e7805c71f58d1bb4bc833a8ff8967372c7a4dc9e7460196593b9f03cfbd6e4524747977dbb9496848f1"
#define INDEPENDENT_SHA256_PMS14_KEY_BLOCK "998c23e7e781c3780ea390112837684a0674bee47f30d7eb67f5f0d90020f278a2d98fde52c7e7f3784bdaa92e830d14de5ec8f22798bd00b6113489a2da604e9a7f1c95e59e8ab1b6908b9a6c378fed457c5b034a7e68ffff25e1890e7b1f0d75464b8248b721a98775cfe990a906133f4d537dabd3bda73508eb6f733289994f753cbb9b60db774f1c01f3b9739053d254ecb773f98642e12d49a99da71352b9c04001be90e020fbae6fe2fb63fcd9d78fbf5e1930114cfa3e1d110a6bf205f946ab787678feb69e988019932deac00fb7a0d0c9ceda8b47a7168adf6d5f9f5aea1009178dc87f631b77bfa2b8401d71ed349df6bdd36f8fe0468948c44bc0"
#define INDEPENDENT_SHA384_PMS14_PRE_MASTER_SECRET "53250b6d005a83ebff11de46fe18"
#define INDEPENDENT_SHA384_PMS14_SESSION_HASH "a4bbbecb595b305597560999c4fb91fb51504f774e5333a1e353c8dca9757e6bebd5aa95a9f3034b8c750c9a40eb56e1"
#define INDEPENDENT_SHA384_PMS14_CLIENT_RANDOM "c2d9de4850605a2e7afc04ae9c5eab601a59601bc1e05c8c80913f5d0d00c199"
#define INDEPENDENT_SHA384_PMS14_SERVER_RANDOM "3859ce699cd924d2f433f8c3865497b1c760068d4378afcae4836562f28670e7"
#define INDEPENDENT_SHA384_PMS14_MASTER_SECRET "bbd331d71a6aabfa6230da162bfb32c40e26e9aaa36ee1fa7a82a661689b5938aa2b4486f6c4243c6f07122fcdb41f4d"
#define INDEPENDENT_SHA384_PMS14_KEY_BLOCK "679e816b5e0efe199675aa1de8cd19399c84d12e03dc667b4b180b74a7e216af6d92eafefb29ea4f6acf4807808edace2cc55a82ca9098f85c1b91170e62ea230a98e9eb04d069a1252f6954f1a00ed09dedbb58abbeae00d4be0b4f1cf00e53a7e0749a2a4b7882e719ef1687c49e7ffbd48891caf22d4b87f57e9d5bdd0dc1ea5adde228f9587206bfa330f8ec5f0f1dd591117daae00f92c794b9c4523be7b0b90aa6292e58221f861f45287322f9bdeca7975f7b390aba2a1c4295939638f18b469a62c38a98e87579dc0d0d77d470a54e52be6dc043a99f09e225b1bbd44901984c6c1d9bbd4395703c31a23119a3e3cdd2f37a92521d39d2f28383403b"
#define INDEPENDENT_SHA512_PMS14_PRE_MASTER_SECRET "8c24e7d9fb45f582d7e2130ffff8"
#define INDEPENDENT_SHA512_PMS14_SESSION_HASH "e7d2e51cdbb2a189992b2669bb0516ef04ae47c6785b70b2e85719c6db8c6f4f7ed8dfe2b35bf6f878bac31a913497fc668cb65100f5d555e06c72286d817709"
#define INDEPENDENT_SHA512_PMS14_CLIENT_RANDOM "47f1feb3f40826545494f50629705c40eefb0f383e56d1b97ed7199c24685a01"
#define INDEPENDENT_SHA512_PMS14_SERVER_RANDOM "54b22762650f4ad0e9d42658bad9d4fb04e800c563c93da33b72c68ee7b2a391"
#define INDEPENDENT_SHA512_PMS14_MASTER_SECRET "82b7db034232a3eb8fc096cbc4387febd51fa52a120d1470fe1416b3cb68b0cf35c06718e22dac54ad8bc986b28e178a"
#define INDEPENDENT_SHA512_PMS14_KEY_BLOCK "16420072a2fba1168294392cb4520c0c25db6ae318b17b9a4165fd1ece75a995731c16ceb8e15b416b65a120c439bb9832ee6319d0235b93989a26ded686fdba1280961b4c40985c874386d14c6e2b666ef562f53fe45419190e6dbacf4c588d58a83d5ada5fc1905fc7e23d7cf5f6dbeabb1b6dfde93070da7e5c773aa1af20dc7dfc8e2c50b8590337aba86d2b7e72f845ec26fea8e000b67f196ade092d471def9de995cb5a29c58b4ebb0b3ff45bec85b71c75bfae9ffbf6432b87b94341e8005d8cd755cff060d02d722f61edcc226ab83688c88056fc8b1334ae74c492c94c8098265b2c6dad96686655db9ca5629e80c4f680182c3683cb18d996bac3"

static int failures;

/* Every buffer of a refusal row lies in this region. */
#define REGION_LEN 2048
static uint8_t region[REGION_LEN];
/* The inputs, in parameter order, and the output. A one-byte overlap with
 * one input reaches no other. */
#define IN_A (region + 600)
#define IN_B (region + 900)
#define IN_C (region + 1200)
#define OUT (region + 1600)

/* A pointer whose range runs past the top of the address space for any
 * length above 3. */
#define TOP ((uint8_t *)(uintptr_t)(UINTPTR_MAX - 3))
#define TOO_LONG ((uintptr_t)(SIZE_MAX / 2) + 1)

static void expect(const char *name, const char *check, int rc, int want) {
    if (rc != want) {
        fprintf(stderr, "%s, %s: rc=%d, expected %d\n", name, check, rc, want);
        failures++;
    }
}

static void expect_true(const char *name, const char *check, int ok) {
    if (!ok) {
        fprintf(stderr, "%s, %s: failed\n", name, check);
        failures++;
    }
}

static int region_untouched(void) {
    for (size_t i = 0; i < REGION_LEN; i++)
        if (region[i] != FILL) return 0;
    return 1;
}

/* One refusal: the region is filled before the call and must hold its fill
 * after it. */
#define REFUSE(fn, check, call, want)                                                     \
    do {                                                                                  \
        memset(region, FILL, sizeof region);                                              \
        expect(fn, check, (call), (want));                                                \
        expect_true(fn, check, region_untouched());                                       \
    } while (0)

typedef int (*MasterSecret)(const uint8_t *, uintptr_t, const uint8_t *, uint8_t *);
typedef int (*KeyExpansion)(const uint8_t *, const uint8_t *, const uint8_t *, uint8_t *,
                            uintptr_t);

typedef struct {
    const char *pre_master_secret, *session_hash, *client_random, *server_random,
        *master_secret, *key_block;
    size_t pre_master_secret_len, key_block_len;
} Case;

#define ACVP_CASE(id, kb)                                                                 \
    {ACVP_##id##_PRE_MASTER_SECRET, ACVP_##id##_SESSION_HASH, ACVP_##id##_CLIENT_RANDOM,    \
     ACVP_##id##_SERVER_RANDOM,     ACVP_##id##_MASTER_SECRET,  ACVP_##id##_KEY_BLOCK, 48, kb}
#define INDEPENDENT_CASE(h, p)                                                            \
    {INDEPENDENT_##h##_PMS##p##_PRE_MASTER_SECRET, INDEPENDENT_##h##_PMS##p##_SESSION_HASH, \
     INDEPENDENT_##h##_PMS##p##_CLIENT_RANDOM,     INDEPENDENT_##h##_PMS##p##_SERVER_RANDOM, \
     INDEPENDENT_##h##_PMS##p##_MASTER_SECRET,     INDEPENDENT_##h##_PMS##p##_KEY_BLOCK,     \
     p,                                            256}
#define N_CASES 6

typedef struct {
    const char *ems_name, *ke_name;
    size_t h;
    MasterSecret ems;
    KeyExpansion ke;
    Case cases[N_CASES];
} Hash;

static const Hash HASHES[] = {
    {"oxi_tls12_extended_master_secret_sha256",
     "oxi_tls12_key_expansion_sha256",
     32,
     oxi_tls12_extended_master_secret_sha256,
     oxi_tls12_key_expansion_sha256,
     {ACVP_CASE(1, 64), ACVP_CASE(61, 128), INDEPENDENT_CASE(SHA256, 48),
      INDEPENDENT_CASE(SHA256, 1), INDEPENDENT_CASE(SHA256, 14), INDEPENDENT_CASE(SHA256, 129)}},
    {"oxi_tls12_extended_master_secret_sha384",
     "oxi_tls12_key_expansion_sha384",
     48,
     oxi_tls12_extended_master_secret_sha384,
     oxi_tls12_key_expansion_sha384,
     {ACVP_CASE(21, 64), ACVP_CASE(81, 128), INDEPENDENT_CASE(SHA384, 48),
      INDEPENDENT_CASE(SHA384, 1), INDEPENDENT_CASE(SHA384, 14), INDEPENDENT_CASE(SHA384, 129)}},
    {"oxi_tls12_extended_master_secret_sha512",
     "oxi_tls12_key_expansion_sha512",
     64,
     oxi_tls12_extended_master_secret_sha512,
     oxi_tls12_key_expansion_sha512,
     {ACVP_CASE(41, 64), ACVP_CASE(101, 128), INDEPENDENT_CASE(SHA512, 48),
      INDEPENDENT_CASE(SHA512, 1), INDEPENDENT_CASE(SHA512, 14), INDEPENDENT_CASE(SHA512, 129)}},
};
#define N_HASHES (sizeof HASHES / sizeof HASHES[0])

#define PMS_LEN 48
/* The shortest pre-master secret the functions accept: 112 bits
 * (SP 800-131A Rev. 2, Table 9). */
#define PMS_MIN 14
#define PMS_MAX 129
#define MS_LEN 48
#define RANDOM_LEN 32
#define KB_LEN 64
#define KB_MAX 256

static size_t from_hex(const char *hex, uint8_t *out, size_t cap) {
    size_t n = strlen(hex) / 2;
    if (n > cap) return 0;
    for (size_t i = 0; i < n; i++) {
        unsigned v;
        if (sscanf(hex + 2 * i, "%2x", &v) != 1) return 0;
        out[i] = (uint8_t)v;
    }
    return n;
}

/* The rows of a process that refuses a valid call: before oxi_init, where
 * `state_code` is NotOperational = 1, or under a restricting profile, where
 * it is AlgorithmRestricted = 6. A NULL pointer and an overlap are refused
 * before it, and a pre-master secret of 0 or 13 bytes and a key block of 0
 * or 257 bytes after it. */
static void restricted_rows(const Hash *s, const char *state, int state_code) {
    char check[128];
#define RESTRICTED(fn, what, call, want)                                                  \
    do {                                                                                  \
        snprintf(check, sizeof check, "%s: %s", state, what);                             \
        REFUSE(fn, check, call, want);                                                    \
    } while (0)
    RESTRICTED(s->ems_name, "NULL session_hash", s->ems(IN_A, PMS_LEN, NULL, OUT),
               OXI_RESULT_NULL_POINTER);
    RESTRICTED(s->ems_name, "master_secret_out over pre_master_secret",
               s->ems(IN_A, PMS_LEN, IN_B, IN_A), OXI_RESULT_INVALID_INPUT);
    RESTRICTED(s->ems_name, "a valid call", s->ems(IN_A, PMS_LEN, IN_B, OUT), state_code);
    RESTRICTED(s->ems_name, "pre_master_secret_len 0", s->ems(IN_A, 0, IN_B, OUT), state_code);
    RESTRICTED(s->ems_name, "pre_master_secret_len 13", s->ems(IN_A, PMS_MIN - 1, IN_B, OUT),
               state_code);
    RESTRICTED(s->ems_name, "NULL pre_master_secret, length 0", s->ems(NULL, 0, IN_B, OUT),
               state_code);
    RESTRICTED(s->ems_name, "an empty pre_master_secret at master_secret_out",
               s->ems(OUT, 0, IN_B, OUT), state_code);
    printf("state_row=%s:%s\n", state, s->ems_name);

    RESTRICTED(s->ke_name, "NULL client_random", s->ke(IN_A, IN_B, NULL, OUT, KB_LEN),
               OXI_RESULT_NULL_POINTER);
    RESTRICTED(s->ke_name, "key_block_out over server_random",
               s->ke(IN_A, IN_B, IN_C, IN_B, KB_LEN), OXI_RESULT_INVALID_INPUT);
    RESTRICTED(s->ke_name, "a valid call", s->ke(IN_A, IN_B, IN_C, OUT, KB_LEN), state_code);
    RESTRICTED(s->ke_name, "key_block_len 0", s->ke(IN_A, IN_B, IN_C, OUT, 0), state_code);
    RESTRICTED(s->ke_name, "NULL key_block_out, length 0", s->ke(IN_A, IN_B, IN_C, NULL, 0),
               state_code);
    RESTRICTED(s->ke_name, "key_block_len 257", s->ke(IN_A, IN_B, IN_C, OUT, KB_MAX + 1),
               state_code);
    printf("state_row=%s:%s\n", state, s->ke_name);
#undef RESTRICTED
}

/* One call that must return 0 and write exactly `want`, `len` bytes, into a
 * buffer with GUARD fill bytes on each side. */
static uint8_t written[KB_MAX + 2 * GUARD];
static void expect_output(const char *name, const char *check, int rc, const uint8_t *want,
                          size_t len) {
    expect(name, check, rc, OXI_RESULT_OK);
    int guards = 1;
    for (size_t g = 0; g < GUARD; g++)
        if (written[g] != FILL || written[GUARD + len + g] != FILL) guards = 0;
    expect_true(name, check, guards && memcmp(written + GUARD, want, len) == 0);
}

static void master_secret_rows(const Hash *s) {
    const char *n = s->ems_name;
    size_t h = s->h;
    /* Each pointer, in parameter order. */
    REFUSE(n, "NULL pre_master_secret", s->ems(NULL, PMS_LEN, IN_B, OUT),
           OXI_RESULT_NULL_POINTER);
    REFUSE(n, "NULL session_hash", s->ems(IN_A, PMS_LEN, NULL, OUT), OXI_RESULT_NULL_POINTER);
    REFUSE(n, "NULL master_secret_out", s->ems(IN_A, PMS_LEN, IN_B, NULL),
           OXI_RESULT_NULL_POINTER);
    REFUSE(n, "pre_master_secret past the top", s->ems(TOP, PMS_LEN, IN_B, OUT),
           OXI_RESULT_INVALID_INPUT);
    REFUSE(n, "pre_master_secret_len above SIZE_MAX / 2", s->ems(IN_A, TOO_LONG, IN_B, OUT),
           OXI_RESULT_INVALID_INPUT);
    REFUSE(n, "session_hash past the top", s->ems(IN_A, PMS_LEN, TOP, OUT),
           OXI_RESULT_INVALID_INPUT);
    REFUSE(n, "master_secret_out past the top", s->ems(IN_A, PMS_LEN, IN_B, TOP),
           OXI_RESULT_INVALID_INPUT);
    REFUSE(n, "NULL pre_master_secret with session_hash past the top",
           s->ems(NULL, PMS_LEN, TOP, OUT), OXI_RESULT_NULL_POINTER);
    REFUSE(n, "pre_master_secret past the top with NULL session_hash",
           s->ems(TOP, PMS_LEN, NULL, OUT), OXI_RESULT_INVALID_INPUT);
    REFUSE(n, "NULL session_hash with master_secret_out past the top",
           s->ems(IN_A, PMS_LEN, NULL, TOP), OXI_RESULT_NULL_POINTER);
    REFUSE(n, "session_hash past the top with NULL master_secret_out",
           s->ems(IN_A, PMS_LEN, TOP, NULL), OXI_RESULT_INVALID_INPUT);
    REFUSE(n, "NULL pre_master_secret, length 0", s->ems(NULL, 0, IN_B, OUT),
           OXI_RESULT_INVALID_INPUT);

    /* The output over each input, by one byte at each end and in full. */
    REFUSE(n, "master_secret_out's first byte on pre_master_secret's last",
           s->ems(IN_A, PMS_LEN, IN_B, IN_A + PMS_LEN - 1), OXI_RESULT_INVALID_INPUT);
    REFUSE(n, "master_secret_out's last byte on pre_master_secret's first",
           s->ems(IN_A, PMS_LEN, IN_B, IN_A - MS_LEN + 1), OXI_RESULT_INVALID_INPUT);
    REFUSE(n, "master_secret_out at pre_master_secret", s->ems(IN_A, PMS_LEN, IN_B, IN_A),
           OXI_RESULT_INVALID_INPUT);
    REFUSE(n, "master_secret_out's first byte on session_hash's last",
           s->ems(IN_A, PMS_LEN, IN_B, IN_B + h - 1), OXI_RESULT_INVALID_INPUT);
    REFUSE(n, "master_secret_out's last byte on session_hash's first",
           s->ems(IN_A, PMS_LEN, IN_B, IN_B - MS_LEN + 1), OXI_RESULT_INVALID_INPUT);
    REFUSE(n, "master_secret_out at session_hash", s->ems(IN_A, PMS_LEN, IN_B, IN_B),
           OXI_RESULT_INVALID_INPUT);
    REFUSE(n, "master_secret_out at pre_master_secret with NULL session_hash",
           s->ems(IN_A, PMS_LEN, NULL, IN_A), OXI_RESULT_NULL_POINTER);
    /* Control: the inputs share bytes with each other, not with the output. */
    expect(n, "control: pre_master_secret over session_hash",
           s->ems(IN_A, PMS_LEN, IN_A, OUT), OXI_RESULT_OK);

    /* The pre-master secret's length. */
    REFUSE(n, "pre_master_secret_len 0", s->ems(IN_A, 0, IN_B, OUT), OXI_RESULT_INVALID_INPUT);
    REFUSE(n, "an empty pre_master_secret at master_secret_out", s->ems(OUT, 0, IN_B, OUT),
           OXI_RESULT_INVALID_INPUT);
    REFUSE(n, "pre_master_secret_len 13", s->ems(IN_A, PMS_MIN - 1, IN_B, OUT),
           OXI_RESULT_INVALID_INPUT);

    /* Each case: a pre-master secret of 14 bytes or more returns 0 and the
     * expected master secret, compared over all 48 bytes; a shorter one
     * returns 5 and writes nothing. */
    for (size_t c = 0; c < N_CASES; c++) {
        const Case *k = &s->cases[c];
        /* Bytes past the pre-master secret hold the fill, not zero: HMAC
         * pads a short key with zeros (FIPS 198-1 §4), so only a non-zero
         * byte makes a function that reads past the length derive a
         * different master secret. */
        uint8_t pms[PMS_MAX], sh[64], want[MS_LEN];
        memset(pms, FILL, sizeof pms);
        size_t pms_len = k->pre_master_secret_len;
        char check[96];
        snprintf(check, sizeof check, "case %zu: the master secret from %zu bytes", c, pms_len);
        if (pms_len == 0 || from_hex(k->pre_master_secret, pms, sizeof pms) != pms_len ||
            from_hex(k->session_hash, sh, sizeof sh) != h ||
            from_hex(k->master_secret, want, sizeof want) != MS_LEN) {
            fprintf(stderr, "%s, %s: a vector has the wrong length\n", n, check);
            failures++;
            continue;
        }
        memset(written, FILL, sizeof written);
        int rc = s->ems(pms, pms_len, sh, written + GUARD);
        if (pms_len >= PMS_MIN) {
            expect_output(n, check, rc, want, MS_LEN);
        } else {
            expect(n, check, rc, OXI_RESULT_INVALID_INPUT);
            int untouched = 1;
            for (size_t i = 0; i < sizeof written; i++)
                if (written[i] != FILL) untouched = 0;
            expect_true(n, check, untouched);
        }
    }
}

static void key_expansion_rows(const Hash *s) {
    const char *n = s->ke_name;
    /* Each pointer, in parameter order. */
    REFUSE(n, "NULL master_secret", s->ke(NULL, IN_B, IN_C, OUT, KB_LEN),
           OXI_RESULT_NULL_POINTER);
    REFUSE(n, "NULL server_random", s->ke(IN_A, NULL, IN_C, OUT, KB_LEN),
           OXI_RESULT_NULL_POINTER);
    REFUSE(n, "NULL client_random", s->ke(IN_A, IN_B, NULL, OUT, KB_LEN),
           OXI_RESULT_NULL_POINTER);
    REFUSE(n, "NULL key_block_out", s->ke(IN_A, IN_B, IN_C, NULL, KB_LEN),
           OXI_RESULT_NULL_POINTER);
    REFUSE(n, "master_secret past the top", s->ke(TOP, IN_B, IN_C, OUT, KB_LEN),
           OXI_RESULT_INVALID_INPUT);
    REFUSE(n, "server_random past the top", s->ke(IN_A, TOP, IN_C, OUT, KB_LEN),
           OXI_RESULT_INVALID_INPUT);
    REFUSE(n, "client_random past the top", s->ke(IN_A, IN_B, TOP, OUT, KB_LEN),
           OXI_RESULT_INVALID_INPUT);
    REFUSE(n, "key_block_out past the top", s->ke(IN_A, IN_B, IN_C, TOP, KB_LEN),
           OXI_RESULT_INVALID_INPUT);
    REFUSE(n, "key_block_len above SIZE_MAX / 2", s->ke(IN_A, IN_B, IN_C, OUT, TOO_LONG),
           OXI_RESULT_INVALID_INPUT);
    REFUSE(n, "NULL master_secret with server_random past the top",
           s->ke(NULL, TOP, IN_C, OUT, KB_LEN), OXI_RESULT_NULL_POINTER);
    REFUSE(n, "master_secret past the top with NULL server_random",
           s->ke(TOP, NULL, IN_C, OUT, KB_LEN), OXI_RESULT_INVALID_INPUT);
    REFUSE(n, "NULL server_random with client_random past the top",
           s->ke(IN_A, NULL, TOP, OUT, KB_LEN), OXI_RESULT_NULL_POINTER);
    REFUSE(n, "server_random past the top with NULL client_random",
           s->ke(IN_A, TOP, NULL, OUT, KB_LEN), OXI_RESULT_INVALID_INPUT);
    REFUSE(n, "NULL client_random with key_block_out past the top",
           s->ke(IN_A, IN_B, NULL, TOP, KB_LEN), OXI_RESULT_NULL_POINTER);
    REFUSE(n, "client_random past the top with NULL key_block_out",
           s->ke(IN_A, IN_B, TOP, NULL, KB_LEN), OXI_RESULT_INVALID_INPUT);
    REFUSE(n, "NULL key_block_out, length 0", s->ke(IN_A, IN_B, IN_C, NULL, 0),
           OXI_RESULT_INVALID_INPUT);

    /* The output over each input, by one byte at each end and in full. */
    static const struct {
        const char *name;
        size_t at, len;
    } inputs[] = {{"master_secret", 600, MS_LEN},
                  {"server_random", 900, RANDOM_LEN},
                  {"client_random", 1200, RANDOM_LEN}};
    for (size_t i = 0; i < 3; i++) {
        char check[128];
        uint8_t *in = region + inputs[i].at;
        snprintf(check, sizeof check, "key_block_out's first byte on %s's last", inputs[i].name);
        REFUSE(n, check, s->ke(IN_A, IN_B, IN_C, in + inputs[i].len - 1, KB_LEN),
               OXI_RESULT_INVALID_INPUT);
        snprintf(check, sizeof check, "key_block_out's last byte on %s's first", inputs[i].name);
        REFUSE(n, check, s->ke(IN_A, IN_B, IN_C, in - KB_LEN + 1, KB_LEN),
               OXI_RESULT_INVALID_INPUT);
        snprintf(check, sizeof check, "key_block_out at %s", inputs[i].name);
        REFUSE(n, check, s->ke(IN_A, IN_B, IN_C, in, KB_LEN), OXI_RESULT_INVALID_INPUT);
    }
    REFUSE(n, "key_block_out at master_secret with NULL client_random",
           s->ke(IN_A, IN_B, NULL, IN_A, KB_LEN), OXI_RESULT_NULL_POINTER);
    /* Control: the inputs share bytes with each other, not with the output. */
    expect(n, "control: the three inputs at one address", s->ke(IN_A, IN_A, IN_A, OUT, KB_LEN),
           OXI_RESULT_OK);

    /* The key block's length. */
    REFUSE(n, "key_block_len 0", s->ke(IN_A, IN_B, IN_C, OUT, 0), OXI_RESULT_INVALID_INPUT);
    REFUSE(n, "key_block_len 257", s->ke(IN_A, IN_B, IN_C, OUT, KB_MAX + 1),
           OXI_RESULT_OUTPUT_TOO_LONG);

    /* Success: each case at its full key block length, and each 256-byte
     * case also at 1 and 255 bytes, compared over every byte written. */
    for (size_t c = 0; c < N_CASES; c++) {
        const Case *k = &s->cases[c];
        uint8_t ms[MS_LEN], sr[RANDOM_LEN], cr[RANDOM_LEN], want[KB_MAX];
        if (from_hex(k->master_secret, ms, sizeof ms) != MS_LEN ||
            from_hex(k->server_random, sr, sizeof sr) != RANDOM_LEN ||
            from_hex(k->client_random, cr, sizeof cr) != RANDOM_LEN ||
            from_hex(k->key_block, want, sizeof want) != k->key_block_len) {
            fprintf(stderr, "%s, case %zu: a vector has the wrong length\n", n, c);
            failures++;
            continue;
        }
        size_t lens[3] = {k->key_block_len, 1, KB_MAX - 1};
        size_t n_lens = k->key_block_len == KB_MAX ? 3 : 1;
        for (size_t i = 0; i < n_lens; i++) {
            char check[64];
            snprintf(check, sizeof check, "case %zu: a key block of %zu bytes", c, lens[i]);
            memset(written, FILL, sizeof written);
            expect_output(n, check, s->ke(ms, sr, cr, written + GUARD, lens[i]), want, lens[i]);
        }
    }
}

static int not_operational_child(int unused) {
    (void)unused;
    for (size_t i = 0; i < N_HASHES; i++)
        restricted_rows(&HASHES[i], "poweroff", OXI_RESULT_NOT_OPERATIONAL);
    return failures != 0;
}

static int profile_child(int profile) {
    if (oxi_init(profile) != 0 || oxi_active_profile() != profile) {
        fprintf(stderr, "profile %d: oxi_init did not activate it\n", profile);
        return 1;
    }
    char state[16];
    snprintf(state, sizeof state, "profile%d", profile);
    for (size_t i = 0; i < N_HASHES; i++)
        restricted_rows(&HASHES[i], state, OXI_RESULT_ALGORITHM_RESTRICTED);
    return failures != 0;
}

/* Runs `body` in a child process with a 600-second alarm, so that a hang
 * is meant to fail the child rather than the run; no test drives a hang. */
static void in_child(const char *name, int (*body)(int), int arg) {
    fflush(NULL);
    pid_t pid = fork();
    if (pid < 0) {
        fprintf(stderr, "%s: fork failed\n", name);
        failures++;
        return;
    }
    if (pid == 0) {
        failures = 0;
        alarm(600);
        int rc = body(arg);
        fflush(NULL);
        _exit(rc);
    }
    int status = 0;
    if (waitpid(pid, &status, 0) != pid || !WIFEXITED(status) || WEXITSTATUS(status) != 0) {
        fprintf(stderr, "%s: child failed (status %d)\n", name, status);
        failures++;
    }
}

#ifdef OXICRYPT_EXPECT_SONAME
/* The path and DT_SONAME of the object that defines
 * oxi_tls12_key_expansion_sha256, or NULLs. */
static void loaded_library(const char **path, const char **soname) {
    Dl_info info;
    struct link_map *map = NULL;
    *path = NULL;
    *soname = NULL;
    if (dladdr1((void *)oxi_tls12_key_expansion_sha256, &info, (void **)&map,
                RTLD_DL_LINKMAP) == 0 ||
        map == NULL)
        return;
    *path = map->l_name;
    const char *strtab = NULL;
    ElfW(Xword) offset = 0;
    int has_soname = 0;
    for (const ElfW(Dyn) *d = map->l_ld; d->d_tag != DT_NULL; d++) {
        /* The dynamic loader has already relocated DT_STRTAB to an address. */
        if (d->d_tag == DT_STRTAB) strtab = (const char *)d->d_un.d_ptr;
        if (d->d_tag == DT_SONAME) {
            offset = d->d_un.d_val;
            has_soname = 1;
        }
    }
    if (strtab != NULL && has_soname) *soname = strtab + offset;
}

static void library_name_rows(void) {
    const char *path, *soname;
    loaded_library(&path, &soname);
    const char *base = path != NULL ? strrchr(path, '/') : NULL;
    base = base != NULL ? base + 1 : path;
    if (base == NULL || strcmp(base, EXPECTED_SONAME) != 0 || soname == NULL ||
        strcmp(soname, EXPECTED_SONAME) != 0) {
        fprintf(stderr, "the loaded library is %s with SONAME %s, expected %s for both\n",
                path != NULL ? path : "(none)", soname != NULL ? soname : "(none)",
                EXPECTED_SONAME);
        failures++;
        return;
    }
    printf("library=%s\n", soname);
}
#endif

int main(void) {
#ifdef OXICRYPT_EXPECT_SONAME
    library_name_rows();
#endif
    /* Before oxi_init in this process, so each child's state is its own. */
    in_child("before oxi_init", not_operational_child, 0);
    in_child("profile 1", profile_child, 1);
    in_child("profile 2", profile_child, 2);
    in_child("profile 3", profile_child, 3);

    if (oxi_init(0) != 0) {
        fprintf(stderr, "oxi_init(Unrestricted) failed\n");
        return 1;
    }
    for (size_t i = 0; i < N_HASHES; i++) {
        master_secret_rows(&HASHES[i]);
        printf("row=%s\n", HASHES[i].ems_name);
        key_expansion_rows(&HASHES[i]);
        printf("row=%s\n", HASHES[i].ke_name);
    }

    if (failures != 0) {
        fprintf(stderr, "test_tls12_kdf_codes: %d failures\n", failures);
        return 1;
    }
    printf("test_tls12_kdf_codes: OK (%zu functions)\n", 2 * N_HASHES);
    return 0;
}
