// SPDX-License-Identifier: MIT
// Worker fase-2 batch D — RISE Trade pass-2 (run 10).
// H-F2-01 (replay permit CM->TM, typehash CM 3-field 0xa9797cb1),
// H-F2-10 retry (struct Disable/EnablePermission: permission SEBELUM nonce —
//   typehash terverifikasi cocok on-chain 0xd0246e99 / 0x48439f6e),
// H-F2-04 (witness terikat target?),
// H-F2-21 (placeBundle: cek margin per-order vs per-bundle).
// Semua test LOG-ONLY.
pragma solidity ^0.8.20;

import "forge-std/Test.sol";

interface IAuth4 {
    function registerSigner(address account, address signer, string calldata message, uint48 nonceAnchor, uint8 nonceBitmap, uint32 expiration, bytes calldata accountSignature) external;
    function approveSingle(address account, address operator, uint96 budget, uint32 allowanceExpiry, uint48 nonceAnchor, uint8 nonceBitmap, bytes calldata signature) external;
    function hasPermission(address account, address signer, uint8 permission) external view returns (bool);
    function verifyWitnessSignature(address account, bytes32 hash, uint48 nonceAnchor, uint8 nonceBitmap, uint32 deadline, uint8 permission, bytes calldata signature) external;
    function disablePermission(address account, address signer, uint48 nonceAnchor, uint8 nonceBitmap, uint8 permission, bytes calldata signature) external;
    function enablePermission(address account, address signer, uint48 nonceAnchor, uint8 nonceBitmap, uint8 permission, bytes calldata signature) external;
}

struct TokenPermissions4 { address token; uint256 amount; }
struct PermitTransferFrom4 { TokenPermissions4 permitted; uint256 nonce; uint256 deadline; }
struct TransferDetails4 { address to; uint256 requestedAmount; }

interface IPermit4 {
    function permitTransferFrom(
        PermitTransferFrom4 calldata permit,
        TransferDetails4 calldata transferDetails,
        address owner,
        bytes calldata signature
    ) external;
    function nonces(address account) external view returns (uint256);
    function DOMAIN_SEPARATOR() external view returns (bytes32);
}

interface ICM4 {
    function deposit(address account, address token, uint256 amount) external;
    function getWithdrawableUSDC(address account) external view returns (uint256);
}

interface IOracle4 {
    function getPerpsMarkPrice(uint16 marketId) external view returns (uint256);
}

interface IERC20min4 {
    function balanceOf(address) external view returns (uint256);
    function approve(address spender, uint256 amount) external returns (bool);
}

struct PlaceOrderParams4 {
    uint16 marketId;
    uint32 sizeSteps;
    uint24 priceTicks;
    uint16 ttlUnits;
    uint8 side;
    uint8 stpMode;
    uint8 orderType;
    bool postOnly;
    bool reduceOnly;
    uint8 timeInForce;
    uint8 headerVersion;
    uint16 builderId;
}

contract RiseForkPhase2DTest is Test {
    address constant AUTH = 0x0D919DAA3f12AE715744Eb648c00066c5DBd66f0;
    address constant OPERATOR_HUB = 0xf665AbA90b6ac7515D50b12FCB4f350136726734;
    address constant ROUTER = 0xaaDDE0CeA454F2bcB26F46ED54C5709B7Bb34a7E;
    address constant PERPS = 0x53f10fAcFC8965750494E6965F5d6dA39B41d852;
    address constant CM = 0x2C03C7d7e2974C6599b6B108879109281ef3F818;
    address constant TM = 0x07DCE641354bBbc93C785f86971ad9f78f676Bd5;
    address constant ORACLE = 0x8fC4D0Cf74cdF595254cB763d4C05D38Df0e9503;
    address constant USDC = 0xe436820ba0C69702c1d3E601d421c0eF38262739;

    uint256 constant ACCT_PK = 1;
    uint256 constant SGNR_PK = 2;
    address acct;
    address sgnr;
    bytes32 domainSep;

    bytes32 constant REG_TH = keccak256("RegisterSigner(address account,address signer,string message,uint32 expiration,uint48 nonceAnchor,uint8 nonceBitmap)");
    bytes32 constant PS_TH = keccak256("PermitSingle(address account,address operator,uint96 budget,uint32 allowanceExpiry,uint48 nonceAnchor,uint8 nonceBitmap)");
    bytes32 constant WIT_TH = keccak256("VerifyWitness(address account,address target,bytes32 hash,uint48 nonceAnchor,uint8 nonceBitmap,uint32 deadline)");
    bytes32 constant DIS_TH2 = keccak256("DisablePermission(address account,address signer,uint8 permission,uint48 nonceAnchor,uint8 nonceBitmap)");
    bytes32 constant ENA_TH2 = keccak256("EnablePermission(address account,address signer,uint8 permission,uint48 nonceAnchor,uint8 nonceBitmap)");
    bytes32 constant ACTION_SEL = keccak256("RISE_PERPS_PLACE_ORDER_V1");
    bytes32 constant TOKEN_PERM_TH = keccak256("TokenPermissions(address token,uint256 amount)");
    bytes32 constant CM_PERMIT_TH = keccak256("PermitTransferFrom(TokenPermissions permitted,uint256 nonce,uint256 deadline)TokenPermissions(address token,uint256 amount)");

    function setUp() public {
        uint256 forkBlock = vm.envUint("FORK_BLOCK");
        vm.createSelectFork(vm.envString("RISE_RPC"), forkBlock);
        acct = vm.addr(ACCT_PK);
        sgnr = vm.addr(SGNR_PK);
        domainSep = keccak256(abi.encode(
            keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)"),
            keccak256(bytes("RISEx")), keccak256(bytes("1")), uint256(4153), AUTH));
        emit log_named_uint("forkBlock", forkBlock);
    }

    function _digest(bytes32 structHash) internal view returns (bytes32) {
        return keccak256(abi.encodePacked("\x19\x01", domainSep, structHash));
    }

    function _sig(uint256 pk, bytes32 structHash) internal view returns (bytes memory) {
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(pk, _digest(structHash));
        return abi.encodePacked(r, s, v);
    }

    function _fundPerps(address user, uint256 amt) internal returns (bool ok) {
        deal(USDC, user, amt);
        vm.startPrank(user);
        IERC20min4(USDC).approve(CM, amt);
        try ICM4(CM).deposit(user, USDC, amt) {
            ok = true;
        } catch (bytes memory r) {
            emit log_named_bytes("FUND: deposit revert", r);
            ok = false;
        }
        vm.stopPrank();
    }

    // ---------- H-F2-01: replay permit CM -> TM ----------
    function test_F201_permitReplay() public {
        bytes32 cmSep = IPermit4(CM).DOMAIN_SEPARATOR();
        bytes32 tmSep = IPermit4(TM).DOMAIN_SEPARATOR();
        emit log_named_bytes32("F201R: CM DOMAIN_SEPARATOR", cmSep);
        emit log_named_bytes32("F201R: TM DOMAIN_SEPARATOR", tmSep);
        emit log_named_uint("F201R: CM.nonces(acct) sebelum", IPermit4(CM).nonces(acct));
        emit log_named_uint("F201R: TM.nonces(acct) sebelum", IPermit4(TM).nonces(acct));
        // setup: acct punya USDC + approve CM & TM agar transfer bisa jalan
        deal(USDC, acct, 10_000e6);
        vm.prank(acct);
        IERC20min4(USDC).approve(CM, 10_000e6);
        vm.prank(acct);
        IERC20min4(USDC).approve(TM, 10_000e6);
        uint256 amount = 1_000e6;
        uint256 deadline = block.timestamp + 3600;
        bytes32 tokenPermHash = keccak256(abi.encode(TOKEN_PERM_TH, USDC, amount));
        bytes32 structHash = keccak256(abi.encode(CM_PERMIT_TH, tokenPermHash, uint256(0), deadline));
        bytes32 digest = keccak256(abi.encodePacked("\x19\x01", cmSep, structHash));
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(ACCT_PK, digest);
        bytes memory sig = abi.encodePacked(r, s, v);
        address recipient = vm.addr(99);
        // KONTROL: permit CM di CM (harus OK bila struct benar)
        try IPermit4(CM).permitTransferFrom(PermitTransferFrom4(TokenPermissions4(USDC, amount), uint256(0), deadline), TransferDetails4(recipient, amount), acct, sig) {
            emit log_string("F201R-CONTROL: permitTransferFrom CM di CM OK (struct + domain CM benar)");
            emit log_named_uint("F201R: saldo recipient sesudah CM", IERC20min4(USDC).balanceOf(recipient));
            emit log_named_uint("F201R: CM.nonces(acct) sesudah", IPermit4(CM).nonces(acct));
            // UJI INTI: permit YANG SAMA di TM (nonce TM masih 0, hanya domain yang beda)
            try IPermit4(TM).permitTransferFrom(PermitTransferFrom4(TokenPermissions4(USDC, amount), uint256(0), deadline), TransferDetails4(recipient, amount), acct, sig) {
                emit log_string("F201R: permit CM DITERIMA TM - REPLAY LINTAS KONTRAK TERBUKTI (H-F2-01 CONFIRM; ukur dana yang bisa digerakkan)");
                emit log_named_uint("F201R: saldo recipient sesudah TM", IERC20min4(USDC).balanceOf(recipient));
            } catch (bytes memory r2) {
                emit log_string("F201R: permit CM DITOLAK TM - replay GUGUR di lapis domain/tanda tangan (H-F2-01 GUGUR)");
                emit log_named_bytes("F201R: TM replay revert", r2);
            }
        } catch (bytes memory r3) {
            emit log_string("F201R-CONTROL: permitTransferFrom CM di CM REVERTED - struct/typehash tebakan salah atau prasyarat lain; H-F2-01 tetap [U]");
            emit log_named_bytes("F201R-CONTROL: CM revert", r3);
        }
    }

    // ---------- H-F2-06: permit melebihi saldo dompet ----------
    function test_F206_overBalance() public {
        bytes32 cmSep = IPermit4(CM).DOMAIN_SEPARATOR();
        uint256 deadline = block.timestamp + 3600;
        address recipient = vm.addr(99);
        deal(USDC, acct, 10_000e6);
        vm.prank(acct);
        IERC20min4(USDC).approve(CM, 10_000e6);
        uint256 nonce = IPermit4(CM).nonces(acct);
        bytes32 sh = keccak256(abi.encode(CM_PERMIT_TH, keccak256(abi.encode(TOKEN_PERM_TH, USDC, 20_000e6)), nonce, deadline));
        bytes32 dg = keccak256(abi.encodePacked("\x19\x01", cmSep, sh));
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(ACCT_PK, dg);
        bytes memory sig = abi.encodePacked(r, s, v);
        try IPermit4(CM).permitTransferFrom(PermitTransferFrom4(TokenPermissions4(USDC, 20_000e6), nonce, deadline), TransferDetails4(recipient, 20_000e6), acct, sig) {
            emit log_string("F206: permit 20.000e6 (saldo 10.000e6) SUCCEEDS - permit bisa memindah melebihi saldo dompet (H-F2-06 arah TERBUKTI; cek dari mana dananya)");
            emit log_named_uint("F206: saldo recipient", IERC20min4(USDC).balanceOf(recipient));
        } catch (bytes memory r2) {
            emit log_string("F206: permit 20.000e6 REVERTS - permit tidak bisa melebihi saldo (H-F2-06 GUGUR di lapis saldo)");
            emit log_named_bytes("F206: revert", r2);
        }
    }

    // ---------- H-F2-10 retry: struct permission SEBELUM nonce ----------
    function test_F210_retry() public {
        uint48 anchor = 1;
        uint32 expiry = uint32(block.timestamp + 30 days);
        bytes32 rh = keccak256(abi.encode(REG_TH, acct, sgnr, keccak256(bytes("RISEx session key")), expiry, anchor, uint8(0)));
        try IAuth4(AUTH).registerSigner(acct, sgnr, "RISEx session key", anchor, 0, expiry, _sig(ACCT_PK, rh)) {
            emit log_string("F210R: registerSigner OK");
        } catch (bytes memory r) {
            emit log_string("F210R: registerSigner REVERTED - uji tidak informatif");
            emit log_named_bytes("F210R: register revert", r);
            return;
        }
        emit log_string(IAuth4(AUTH).hasPermission(acct, sgnr, 2) ? "F210R: hasPermission(signer,2) awal = TRUE" : "F210R: hasPermission(signer,2) awal = false");
        // disable sebagai SIGNER (bit 1) dengan struct yang benar
        bytes32 dh = keccak256(abi.encode(DIS_TH2, acct, sgnr, uint8(2), anchor, uint8(1)));
        try IAuth4(AUTH).disablePermission(acct, sgnr, anchor, 1, 2, _sig(SGNR_PK, dh)) {
            emit log_string("F210R: disablePermission as SIGNER OK (struct benar)");
        } catch (bytes memory r) {
            emit log_string("F210R: disablePermission as SIGNER REVERTED - struct mungkin masih salah atau disable butuh pihak lain");
            emit log_named_bytes("F210R: disable-signer revert", r);
            return;
        }
        emit log_string(IAuth4(AUTH).hasPermission(acct, sgnr, 2) ? "F210R: hasPermission(signer,2) sesudah disable = TRUE (disable tidak berpengaruh?!)" : "F210R: hasPermission(signer,2) sesudah disable = false (disable bekerja)");
        // enable sebagai SIGNER (bit 2) - harus gagal bila asimetri benar
        bytes32 eh = keccak256(abi.encode(ENA_TH2, acct, sgnr, uint8(2), anchor, uint8(2)));
        try IAuth4(AUTH).enablePermission(acct, sgnr, anchor, 2, 2, _sig(SGNR_PK, eh)) {
            emit log_string("F210R: enablePermission as SIGNER SUCCEEDS - signer bisa mengaktifkan kembali permission sendiri (H-F2-10 MEKANISME TERBUKTI; ukur dampak)");
            emit log_string(IAuth4(AUTH).hasPermission(acct, sgnr, 2) ? "F210R: hasPermission sesudah self-enable = TRUE" : "F210R: hasPermission sesudah self-enable = false");
        } catch (bytes memory r) {
            emit log_string("F210R: enablePermission as SIGNER REVERTS - asimetri ditegakkan (H-F2-10 GUGUR di lapis enable)");
            emit log_named_bytes("F210R: enable-signer revert", r);
            bytes32 eh2 = keccak256(abi.encode(ENA_TH2, acct, sgnr, uint8(2), anchor, uint8(3)));
            try IAuth4(AUTH).enablePermission(acct, sgnr, anchor, 3, 2, _sig(ACCT_PK, eh2)) {
                emit log_string("F210R-CONTROL: enablePermission as ACCOUNT OK (kontrol lolos)");
                emit log_string(IAuth4(AUTH).hasPermission(acct, sgnr, 2) ? "F210R-CONTROL: hasPermission sesudah account-enable = TRUE" : "F210R-CONTROL: hasPermission sesudah account-enable = false");
            } catch (bytes memory r2) {
                emit log_string("F210R-CONTROL: enablePermission as ACCOUNT REVERTED - kontrol gagal, hasil enable-signer tidak informatif");
                emit log_named_bytes("F210R-CONTROL: enable-account revert", r2);
            }
        }
    }

    // ---------- H-F2-04: witness terikat target? ----------
    function test_F204_witnessTarget() public {
        uint48 anchor = 1;
        uint32 expiry = uint32(block.timestamp + 30 days);
        uint32 deadline = uint32(block.timestamp + 3600);
        bytes32 sh = keccak256(abi.encode(PS_TH, acct, OPERATOR_HUB, uint96(10_000_000000), expiry, anchor, uint8(0)));
        try IAuth4(AUTH).approveSingle(acct, OPERATOR_HUB, 10_000_000000, expiry, anchor, 0, _sig(ACCT_PK, sh)) {
            emit log_string("F204: approveSingle OK");
        } catch (bytes memory r) {
            emit log_string("F204: approveSingle REVERTED - uji tidak informatif");
            emit log_named_bytes("F204: approve revert", r);
            return;
        }
        bytes32 rh = keccak256(abi.encode(REG_TH, acct, sgnr, keccak256(bytes("RISEx session key")), expiry, anchor, uint8(1)));
        try IAuth4(AUTH).registerSigner(acct, sgnr, "RISEx session key", anchor, 1, expiry, _sig(ACCT_PK, rh)) {
            emit log_string("F204: registerSigner OK");
        } catch (bytes memory r) {
            emit log_string("F204: registerSigner REVERTED - uji tidak informatif");
            emit log_named_bytes("F204: register revert", r);
            return;
        }
        uint256 mark = IOracle4(ORACLE).getPerpsMarkPrice(1);
        uint24 ticks = uint24((mark * 999 / 1000) / 1e17);
        uint88 orderData = (uint88(1) << 70) | (uint88(200) << 38) | (uint88(ticks) << 14) | (uint88(0x22) << 6) | (uint88(1) << 1);
        bytes32 actionHash = keccak256(abi.encode(ACTION_SEL, uint8(0x01), orderData, uint16(0), uint64(0), uint16(0)));
        // KONTROL: witness target=ROUTER, dipanggil sebagai ROUTER (bit 2)
        bytes32 shCtl = keccak256(abi.encode(WIT_TH, acct, ROUTER, actionHash, anchor, uint8(2), deadline));
        vm.prank(ROUTER);
        try IAuth4(AUTH).verifyWitnessSignature(acct, actionHash, anchor, 2, deadline, 2, _sig(SGNR_PK, shCtl)) {
            emit log_string("F204-CONTROL: witness target=ROUTER via ROUTER OK");
        } catch (bytes memory r) {
            emit log_string("F204-CONTROL: witness target=ROUTER via ROUTER REVERTED - konstruksi salah, uji tidak informatif");
            emit log_named_bytes("F204-CONTROL: revert", r);
            return;
        }
        // UJI A: witness target=ROUTER (bit 3), dipanggil sebagai PERPS (bukan ROUTER)
        bytes32 shA = keccak256(abi.encode(WIT_TH, acct, ROUTER, actionHash, anchor, uint8(3), deadline));
        vm.prank(PERPS);
        try IAuth4(AUTH).verifyWitnessSignature(acct, actionHash, anchor, 3, deadline, 2, _sig(SGNR_PK, shA)) {
            emit log_string("F204-A: witness target=ROUTER via PERPS SUCCEEDS - witness TIDAK terikat pemanggil (H-F2-04 MEKANISME TERBUKTI)");
        } catch (bytes memory r) {
            emit log_string("F204-A: witness target=ROUTER via PERPS REVERTS - target diturunkan dari msg.sender dan diperiksa (H-F2-04 GUGUR di lapis target)");
            emit log_named_bytes("F204-A: revert", r);
        }
        // UJI B: witness target=PERPS (bit 4), dipanggil sebagai ROUTER
        bytes32 shB = keccak256(abi.encode(WIT_TH, acct, PERPS, actionHash, anchor, uint8(4), deadline));
        vm.prank(ROUTER);
        try IAuth4(AUTH).verifyWitnessSignature(acct, actionHash, anchor, 4, deadline, 2, _sig(SGNR_PK, shB)) {
            emit log_string("F204-B: witness target=PERPS via ROUTER SUCCEEDS - target di struct tidak diperiksa vs pemanggil (H-F2-04 MEKANISME TERBUKTI)");
        } catch (bytes memory r) {
            emit log_string("F204-B: witness target=PERPS via ROUTER REVERTS - target struct harus sama dengan pemanggil (H-F2-04 GUGUR di lapis target)");
            emit log_named_bytes("F204-B: revert", r);
        }
    }

    // ---------- H-F2-21: placeBundle margin per-order vs per-bundle ----------
    function test_F221_bundleMargin() public {
        address victim = vm.addr(77);
        bool funded = _fundPerps(victim, 2_000_000000);
        emit log_string(funded ? "F221: funding victim 2.000 USDC OK" : "F221: funding victim GAGAL - uji tidak informatif");
        if (!funded) return;
        uint256 mark = IOracle4(ORACLE).getPerpsMarkPrice(15);
        uint24 ticks = uint24((mark * 999 / 1000) / 1e17);
        PlaceOrderParams4 memory p = PlaceOrderParams4({
            marketId: 15, sizeSteps: 5000, priceTicks: ticks, ttlUnits: 0,
            side: 0, stpMode: 0, orderType: 1, postOnly: true, reduceOnly: false,
            timeInForce: 0, headerVersion: 1, builderId: 0
        });
        uint256 wdBefore = ICM4(CM).getWithdrawableUSDC(victim);
        emit log_named_uint("F221: withdrawable victim sebelum", wdBefore);
        // KONTROL: bundle 1 order sebagai victim
        PlaceOrderParams4[] memory one = new PlaceOrderParams4[](1);
        one[0] = p;
        vm.prank(victim);
        (bool okCtl, bytes memory retCtl) = ROUTER.call(abi.encodeWithSelector(bytes4(0xfa0b09d8), uint16(15), one, false));
        emit log_string(okCtl ? "F221-CONTROL: placeBundle 1 order OK" : "F221-CONTROL: placeBundle 1 order REVERT - kalibrasi/encoding salah, uji bundle tidak informatif");
        if (!okCtl) {
            emit log_named_bytes("F221-CONTROL: revert", retCtl);
            return;
        }
        emit log_named_uint("F221: placeBundle 1 order returndata len", retCtl.length);
        uint256 wdAfterOne = ICM4(CM).getWithdrawableUSDC(victim);
        emit log_named_uint("F221: withdrawable sesudah 1 order", wdAfterOne);
        emit log_named_uint("F221: margin terkonsumsi 1 order (USDC 6 des)", wdBefore - wdAfterOne);
        // UJI: bundle 2 order identik, atomic=false
        PlaceOrderParams4[] memory two = new PlaceOrderParams4[](2);
        two[0] = p;
        two[1] = p;
        vm.prank(victim);
        (bool ok, bytes memory ret) = ROUTER.call(abi.encodeWithSelector(bytes4(0xfa0b09d8), uint16(15), two, false));
        emit log_string(ok ? "F221: placeBundle 2 order SUCCEEDS" : "F221: placeBundle 2 order REVERTS");
        if (!ok) emit log_named_bytes("F221: bundle-2 revert", ret);
        else emit log_named_uint("F221: placeBundle 2 order returndata len", ret.length);
        uint256 wdAfterTwo = ICM4(CM).getWithdrawableUSDC(victim);
        emit log_named_uint("F221: withdrawable sesudah bundle 2", wdAfterTwo);
        emit log_named_uint("F221: margin terkonsumsi bundle 2 (USDC 6 des)", wdAfterOne - wdAfterTwo);
    }
}
