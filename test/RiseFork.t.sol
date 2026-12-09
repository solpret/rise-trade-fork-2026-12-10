// SPDX-License-Identifier: MIT
// Worker E — RISE Trade pass-1 (TERBATAS), fork mainnet lokal.
// H-C-01 / H-C-03 / H-C-04 (Authorization) + bacaan live H-C-09 / H-C-11 / H-C-13 / H-C-15.
// TIDAK ada dana live, TIDAK ada tx mainnet. Semua akun adalah kunci uji fork.
// Fork: vm.createFork("https://rpc.risechain.com", FORK_BLOCK) — block = latest-32 saat run.
pragma solidity ^0.8.20;

import "forge-std/Test.sol";

interface IAuth {
    function registerSenderSigner(address signer, uint48 nonceAnchor, uint8 nonceBitmap, uint32 expiration) external;
    function registerSigner(address account, address signer, string calldata message, uint48 nonceAnchor, uint8 nonceBitmap, uint32 expiration, bytes calldata accountSignature) external;
    function revokeSigner(address account, address signer, uint48 nonceAnchor, uint8 nonceBitmap, bytes calldata accountSignature) external;
    function approveSingle(address account, address operator, uint96 budget, uint32 allowanceExpiry, uint48 nonceAnchor, uint8 nonceBitmap, bytes calldata signature) external;
    function getAllowance(address account, address operator) external view returns (uint96 budget, uint32 expiry);
    function getSessionKeyStatus(address account, address signer) external view returns (uint8);
    function sessionKeys(address account, address signer) external view returns (uint32 expiration, uint32 permissionBitmap, uint8 status);
    function getNonceState(address account) external view returns (uint48 anchor, uint256 bitmap);
    function isNonceUsed(address account, uint48 nonceAnchor, uint8 nonceBitmap) external view returns (bool);
    function lockdownAllowance(address operator) external;
    function consumeAllowanceOnBehalf(address account, address operator, uint8 permission, uint256 amount) external;
    function hasPermission(address account, address signer, uint8 permission) external view returns (bool);
    function verifyWitnessSignature(address account, bytes32 hash, uint48 nonceAnchor, uint8 nonceBitmap, uint32 deadline, uint8 permission, bytes calldata signature) external;
    function REGISTER_SIGNER_TYPEHASH() external view returns (bytes32);
    function VERIFY_SIGNER_TYPEHASH() external view returns (bytes32);
    function REVOKE_SIGNER_TYPEHASH() external view returns (bytes32);
    function VERIFY_WITNESS_TYPEHASH() external view returns (bytes32);
    function PERMIT_SINGLE_TYPEHASH() external view returns (bytes32);
}

interface IFeeManager {
    function getMaxBuilderFeeBpsCap() external view returns (uint16);
    function getBuilderMaxFeeBps(uint32 a, uint16 b) external view returns (uint16);
}

interface IPerps {
    function getTotalMarkets() external view returns (uint16);
    function getOpenInterest(uint16 marketId) external view returns (uint256);
    function getOpenInterestUpperBound(uint16 marketId) external view returns (uint256);
    function getMarketConfig(uint16 marketId) external view returns (bytes memory);
}

interface IStork {
    function getMaxPriceAge() external view returns (uint64);
}

interface IOracle {
    function getPerpsMarkPrice(uint16 marketId) external view returns (uint256);
    function getPerpsIndexPrice(uint16 marketId) external view returns (uint256);
    function getPerpsImpactPrices(uint16 marketId) external view returns (uint256, uint256);
}

interface IFunding {
    function getFundingClamp(uint16 marketId) external view returns (int256, int256);
    function getPendingFunding(uint16 marketId) external view returns (uint256);
    function getFundingDampener(uint16 marketId) external view returns (int256);
    function getInterestRate(uint16 marketId) external view returns (int256);
    function processFunding(uint16 marketId) external;
    function settleFundingRate(uint16 marketId) external;
    function snapshotAndSettleFunding(uint16 marketId) external;
}

contract RiseForkTest is Test {
    address constant AUTH = 0x0D919DAA3f12AE715744Eb648c00066c5DBd66f0;
    address constant OPERATOR_HUB = 0xf665AbA90b6ac7515D50b12FCB4f350136726734;
    address constant ROUTER = 0xaaDDE0CeA454F2bcB26F46ED54C5709B7Bb34a7E;
    address constant FEE = 0x11541dc387b9C307043ea732127DF92b80bab52b;
    address constant PERPS = 0x53f10fAcFC8965750494E6965F5d6dA39B41d852;
    address constant STORK = 0x76A559C716c5B93b9d743e08D9E9f23f96a4f975;
    address constant ORACLE = 0x8fC4D0Cf74cdF595254cB763d4C05D38Df0e9503;
    address constant FUNDING = 0x069eDF2C2A3c93b54640Ae142B9f5375fe4A207a;

    uint256 constant ACCT_PK = 1;
    uint256 constant SGNR_PK = 2;
    address acct;
    address sgnr;
    bytes32 domainSep;

    bytes32 constant REG_TH = keccak256("RegisterSigner(address account,address signer,string message,uint32 expiration,uint48 nonceAnchor,uint8 nonceBitmap)");
    bytes32 constant REV_TH = keccak256("RevokeSigner(address account,address signer,uint48 nonceAnchor,uint8 nonceBitmap)");
    bytes32 constant VER_TH = keccak256("VerifySigner(address account,uint48 nonceAnchor,uint8 nonceBitmap)");
    bytes32 constant WIT_TH = keccak256("VerifyWitness(address account,address target,bytes32 hash,uint48 nonceAnchor,uint8 nonceBitmap,uint32 deadline)");
    bytes32 constant PS_TH = keccak256("PermitSingle(address account,address operator,uint96 budget,uint32 allowanceExpiry,uint48 nonceAnchor,uint8 nonceBitmap)");

    function setUp() public {
        uint256 forkBlock = vm.envUint("FORK_BLOCK");
        vm.createSelectFork(vm.envString("RISE_RPC"), forkBlock);
        acct = vm.addr(ACCT_PK);
        sgnr = vm.addr(SGNR_PK);
        domainSep = keccak256(abi.encode(
            keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)"),
            keccak256(bytes("RISEx")), keccak256(bytes("1")), uint256(4153), AUTH));
        emit log_named_uint("forkBlock", forkBlock);
        emit log_named_uint("forkTimestamp", block.timestamp);
    }

    function _digest(bytes32 structHash) internal view returns (bytes32) {
        return keccak256(abi.encodePacked("\x19\x01", domainSep, structHash));
    }

    function _sig(uint256 pk, bytes32 structHash) internal view returns (bytes memory) {
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(pk, _digest(structHash));
        return abi.encodePacked(r, s, v);
    }

    // ---------- D2: typehash on-chain vs string docs (log perbandingan, bukan assert keras) ----------
    function test_D2_typehashes() public {
        emit log_named_bytes32("D2: onchain REGISTER", IAuth(AUTH).REGISTER_SIGNER_TYPEHASH());
        emit log_named_bytes32("D2: computed REGISTER(S12)", REG_TH);
        emit log_named_bytes32("D2: onchain REVOKE", IAuth(AUTH).REVOKE_SIGNER_TYPEHASH());
        emit log_named_bytes32("D2: computed REVOKE", REV_TH);
        emit log_named_bytes32("D2: onchain VERIFY_SIGNER", IAuth(AUTH).VERIFY_SIGNER_TYPEHASH());
        emit log_named_bytes32("D2: computed VERIFY_SIGNER", VER_TH);
        emit log_named_bytes32("D2: onchain VERIFY_WITNESS", IAuth(AUTH).VERIFY_WITNESS_TYPEHASH());
        emit log_named_bytes32("D2: computed VERIFY_WITNESS", WIT_TH);
        emit log_named_bytes32("D2: onchain PERMIT_SINGLE", IAuth(AUTH).PERMIT_SINGLE_TYPEHASH());
        emit log_named_bytes32("D2: computed PERMIT_SINGLE(candidate)", PS_TH);
        emit log_string(IAuth(AUTH).REGISTER_SIGNER_TYPEHASH() == REG_TH ? "D2: REGISTER = S12 (dengan account) COCOK" : "D2: REGISTER != S12");
        emit log_string(IAuth(AUTH).PERMIT_SINGLE_TYPEHASH() == PS_TH ? "D2: PERMIT_SINGLE candidate COCOK" : "D2: PERMIT_SINGLE candidate TIDAK COCOK");
    }

    // ---------- H-C-03: bitmap 208/255 di jalur registerSenderSigner ----------
    function test_HC03_bitmapBounds_registerSender() public {
        address a = vm.addr(0xA11CE);
        uint32 exp = uint32(block.timestamp + 30 days);
        // bit 207 harus lolos
        vm.prank(a);
        IAuth(AUTH).registerSenderSigner(sgnr, 1, 207, exp);
        assertEq(uint256(IAuth(AUTH).getSessionKeyStatus(a, sgnr)), 1, "bit207 must activate");
        assertTrue(IAuth(AUTH).isNonceUsed(a, 1, 207), "bit207 must be consumed");
        // pakai ulang bit 207 -> NonceUsed (dengan argumen lengkap; expectRevert
        // bare-selector gagal karena error membawa argumen)
        vm.prank(a);
        vm.expectRevert(abi.encodeWithSelector(bytes4(keccak256("NonceUsed(address,uint48,uint8)")), a, uint48(1), uint8(207)));
        IAuth(AUTH).registerSenderSigner(vm.addr(0xBEEF), 1, 207, exp);
        // bit 208 -> InvalidNonceIndex
        vm.prank(a);
        vm.expectRevert(abi.encodeWithSelector(bytes4(keccak256("InvalidNonceIndex(uint8)")), uint8(208)));
        IAuth(AUTH).registerSenderSigner(vm.addr(0xBEEF), 1, 208, exp);
        // bit 255 -> InvalidNonceIndex
        vm.prank(a);
        vm.expectRevert(abi.encodeWithSelector(bytes4(keccak256("InvalidNonceIndex(uint8)")), uint8(255)));
        IAuth(AUTH).registerSenderSigner(vm.addr(0xBEEF), 1, 255, exp);
    }

    // ---------- H-C-04: expiration = 0 ----------
    function test_HC04_expirationZero() public {
        address a = vm.addr(0xC04);
        uint48 anchor = 1;
        // Jika baris ini revert InvalidExpiration -> H-C-04 GUGUR di titik ini.
        vm.prank(a);
        try IAuth(AUTH).registerSenderSigner(sgnr, anchor, 0, 0) {
            emit log_string("HC04: expiration=0 ACCEPTED at registration");
            (uint32 expStored, , uint8 st) = IAuth(AUTH).sessionKeys(a, sgnr);
            emit log_named_uint("HC04: stored expiration", expStored);
            assertEq(uint256(st), 1, "must be Active");
            // warp +2 tahun, lalu uji apakah signer masih bisa verifyWitness
            vm.warp(block.timestamp + 730 days);
            assertEq(uint256(IAuth(AUTH).getSessionKeyStatus(a, sgnr)), 1, "still Active after +2y?");
            bytes32 h = keccak256("worker-e-probe");
            bytes32 sh = keccak256(abi.encode(WIT_TH, a, ROUTER, h, anchor, uint8(1), uint32(block.timestamp + 3600)));
            bytes memory sig = _sig(SGNR_PK, sh);
            // verifyWitnessSignature reverts bila signer kedaluwarsa / tak berizin
            try IAuth(AUTH).verifyWitnessSignature(a, h, anchor, 1, uint32(block.timestamp + 3600), 2, sig) {
                emit log_string("HC04: witness STILL VERIFIES after +2y with expiration=0 -> NEVER EXPIRES");
            } catch (bytes memory r2) {
                emit log_string("HC04: witness REVERTS after +2y despite expiration=0 (expiry enforced elsewhere?)");
                emit log_named_bytes("HC04: witness revert", r2);
            }
        } catch (bytes memory reason) {
            emit log_string("HC04: expiration=0 REJECTED at registration");
            emit log_named_bytes("HC04: revert reason", reason);
        }
    }

    // ---------- H-C-01: allowance vs revoke ----------
    function test_HC01_allowanceSurvivesRevoke() public {
        uint48 anchor = 1;
        uint32 expiry = uint32(block.timestamp + 30 days);
        uint96 budget = 10_000_000000; // 10.000 USDC (6 desimal) — budget uji, BUKAN dana korban
        // 1) approveSingle (bit 0)
        bytes32 sh = keccak256(abi.encode(PS_TH, acct, OPERATOR_HUB, budget, expiry, anchor, uint8(0)));
        try IAuth(AUTH).approveSingle(acct, OPERATOR_HUB, budget, expiry, anchor, 0, _sig(ACCT_PK, sh)) {
            emit log_string("HC01: approveSingle OK");
        } catch (bytes memory r) {
            emit log_string("HC01: approveSingle REVERTED (PermitSingle candidate salah / caller dibatasi)");
            emit log_named_bytes("HC01: approve revert", r);
            return;
        }
        (uint96 b0, uint32 e0) = IAuth(AUTH).getAllowance(acct, OPERATOR_HUB);
        emit log_named_uint("HC01: allowance budget after approve", b0);
        emit log_named_uint("HC01: allowance expiry after approve", e0);
        // 2) registerSigner (bit 1)
        bytes32 rh = keccak256(abi.encode(REG_TH, acct, sgnr, keccak256(bytes("RISEx session key")), expiry, anchor, uint8(1)));
        try IAuth(AUTH).registerSigner(acct, sgnr, "RISEx session key", anchor, 1, expiry, _sig(ACCT_PK, rh)) {
            emit log_string("HC01: registerSigner OK");
        } catch (bytes memory r) {
            emit log_string("HC01: registerSigner REVERTED");
            emit log_named_bytes("HC01: register revert", r);
            return;
        }
        emit log_named_uint("HC01: signer status after register (1=Active)", IAuth(AUTH).getSessionKeyStatus(acct, sgnr));
        // 3) revokeSigner (bit 2)
        bytes32 vh = keccak256(abi.encode(REV_TH, acct, sgnr, anchor, uint8(2)));
        try IAuth(AUTH).revokeSigner(acct, sgnr, anchor, 2, _sig(ACCT_PK, vh)) {
            emit log_string("HC01: revokeSigner OK");
        } catch (bytes memory r) {
            emit log_string("HC01: revokeSigner REVERTED");
            emit log_named_bytes("HC01: revoke revert", r);
            return;
        }
        emit log_named_uint("HC01: signer status after revoke (3=Revoked)", IAuth(AUTH).getSessionKeyStatus(acct, sgnr));
        // 4) allowance sesudah revoke — INI inti H-C-01
        (uint96 b1, uint32 e1) = IAuth(AUTH).getAllowance(acct, OPERATOR_HUB);
        emit log_named_uint("HC01: allowance budget AFTER revokeSigner", b1);
        emit log_named_uint("HC01: allowance expiry AFTER revokeSigner", e1);
        // 5) lockdownAllowance sebagai akun — apakah itu jalur pencabutan yang dimaksud?
        vm.prank(acct);
        try IAuth(AUTH).lockdownAllowance(OPERATOR_HUB) {
            (uint96 b2, uint32 e2) = IAuth(AUTH).getAllowance(acct, OPERATOR_HUB);
            emit log_named_uint("HC01: allowance budget AFTER lockdownAllowance", b2);
            emit log_named_uint("HC01: allowance expiry AFTER lockdownAllowance", e2);
        } catch (bytes memory reason) {
            emit log_string("HC01: lockdownAllowance as account REVERTED");
            emit log_named_bytes("HC01: lockdown revert", reason);
        }
        // 6) consumeAllowanceOnBehalf sebagai router (jalur yang dipakai order JWT)
        vm.prank(ROUTER);
        try IAuth(AUTH).consumeAllowanceOnBehalf(acct, OPERATOR_HUB, 2, 100_000000) {
            (uint96 b3, ) = IAuth(AUTH).getAllowance(acct, OPERATOR_HUB);
            emit log_named_uint("HC01: allowance budget AFTER router consume 100 USDC", b3);
        } catch (bytes memory reason) {
            emit log_string("HC01: router consumeAllowanceOnBehalf REVERTED");
            emit log_named_bytes("HC01: consume revert", reason);
        }
    }

    // ---------- Bacaan live (log saja, bukan vonis) ----------
    function test_reads_HC09_HC11_HC13_HC15() public {
        emit log_named_uint("HC11: getMaxBuilderFeeBpsCap", IFeeManager(FEE).getMaxBuilderFeeBpsCap());
        emit log_named_uint("HC11: getBuilderMaxFeeBps(0,0)", IFeeManager(FEE).getBuilderMaxFeeBps(0, 0));
        emit log_named_uint("HC11: getBuilderMaxFeeBps(1,0)", IFeeManager(FEE).getBuilderMaxFeeBps(1, 0));
        emit log_named_uint("HC09: totalMarkets", IPerps(PERPS).getTotalMarkets());
        emit log_named_uint("HC09: OI BTC m1", IPerps(PERPS).getOpenInterest(1));
        emit log_named_uint("HC09: OI upper BTC m1", IPerps(PERPS).getOpenInterestUpperBound(1));
        emit log_named_uint("HC09: OI AERO m15", IPerps(PERPS).getOpenInterest(15));
        emit log_named_uint("HC09: OI upper AERO m15", IPerps(PERPS).getOpenInterestUpperBound(15));
        emit log_named_uint("HC13: stork maxPriceAge", IStork(STORK).getMaxPriceAge());
        emit log_named_uint("HC13: mark BTC m1", IOracle(ORACLE).getPerpsMarkPrice(1));
        emit log_named_uint("HC13: index BTC m1", IOracle(ORACLE).getPerpsIndexPrice(1));
        emit log_named_uint("HC15: pendingFunding m15", IFunding(FUNDING).getPendingFunding(15));
        emit log_named_int("HC15: dampener m15", IFunding(FUNDING).getFundingDampener(15));
        emit log_named_int("HC15: interest m15", IFunding(FUNDING).getInterestRate(15));
    }

    // ---------- H-C-13: funding settlement sesudah feed stale (warp 61 mnt) ----------
    function test_HC13_fundingAfterStale() public {
        uint256 markBefore = IOracle(ORACLE).getPerpsMarkPrice(1);
        emit log_named_uint("HC13: mark m1 before warp", markBefore);
        vm.warp(block.timestamp + 61 minutes);
        // harga: revert (diblokir) atau nilai basi?
        try IOracle(ORACLE).getPerpsMarkPrice(1) returns (uint256 m) {
            emit log_named_uint("HC13: mark m1 after +61min warp (STALE? value)", m);
        } catch (bytes memory r) {
            emit log_string("HC13: getPerpsMarkPrice REVERTS after +61min");
            emit log_named_bytes("HC13: mark revert", r);
        }
        try IOracle(ORACLE).getPerpsIndexPrice(1) returns (uint256 v) {
            emit log_named_uint("HC13: index m1 after +61min warp", v);
        } catch (bytes memory r) {
            emit log_string("HC13: getPerpsIndexPrice REVERTS after +61min");
            emit log_named_bytes("HC13: index revert", r);
        }
        // settlement funding: jalan / revert? (dari alamat acak — bila keeper-gated, revert-nya dicatat)
        try IFunding(FUNDING).processFunding(1) {
            emit log_string("HC13: processFunding(1) SUCCEEDS after +61min stale (from random caller)");
        } catch (bytes memory r) {
            emit log_string("HC13: processFunding(1) REVERTS after +61min stale (from random caller)");
            emit log_named_bytes("HC13: processFunding revert", r);
        }
        try IFunding(FUNDING).settleFundingRate(1) {
            emit log_string("HC13: settleFundingRate(1) SUCCEEDS after +61min stale (from random caller)");
        } catch (bytes memory r) {
            emit log_string("HC13: settleFundingRate(1) REVERTS after +61min stale (from random caller)");
            emit log_named_bytes("HC13: settleFunding revert", r);
        }
    }
}
