// SPDX-License-Identifier: MIT
// Worker fase-2 batch C — RISE Trade pass-2.
// H-F2-28 (revoked signer witness), H-F2-10 (disable/enable permission),
// H-F2-14 direct-call probes, H-F2-01/03 (domain separator CM/TM + nonce spaces),
// H-F2-12/13 (approve dengan userId riil), H-F2-22 (selfBatchPlacement),
// H-F2-26 (backfill gaps), H-F2-09 (ERC1271 witness).
// Semua test LOG-ONLY (tidak ada assert keras yang menggagalkan suite).
// Fork: vm.createFork("https://rpc.risechain.com", FORK_BLOCK).
pragma solidity ^0.8.20;

import "forge-std/Test.sol";

interface IAuth3 {
    function registerSigner(address account, address signer, string calldata message, uint48 nonceAnchor, uint8 nonceBitmap, uint32 expiration, bytes calldata accountSignature) external;
    function revokeSigner(address account, address signer, uint48 nonceAnchor, uint8 nonceBitmap, bytes calldata accountSignature) external;
    function approveSingle(address account, address operator, uint96 budget, uint32 allowanceExpiry, uint48 nonceAnchor, uint8 nonceBitmap, bytes calldata signature) external;
    function getAllowance(address account, address operator) external view returns (uint96 budget, uint32 expiry);
    function getSessionKeyStatus(address account, address signer) external view returns (uint8);
    function hasPermission(address account, address signer, uint8 permission) external view returns (bool);
    function getNonceState(address account) external view returns (uint48 anchor, uint256 bitmap);
    function verifyWitnessSignature(address account, bytes32 hash, uint48 nonceAnchor, uint8 nonceBitmap, uint32 deadline, uint8 permission, bytes calldata signature) external;
    function disablePermission(address account, address signer, uint48 nonceAnchor, uint8 nonceBitmap, uint8 permission, bytes calldata signature) external;
    function enablePermission(address account, address signer, uint48 nonceAnchor, uint8 nonceBitmap, uint8 permission, bytes calldata signature) external;
    function DISABLE_PERMISSION_TYPEHASH() external view returns (bytes32);
    function ENABLE_PERMISSION_TYPEHASH() external view returns (bytes32);
}

interface IFee3 {
    function getMaxBuilderFeeBpsCap() external view returns (uint16);
    function getBuilderMaxFeeBps(uint32 a, uint16 b) external view returns (uint16);
    function approveBuilderFeeByRouter(uint32 a, uint16 b, uint16 c) external;
}

interface ICM3 {
    function deposit(address account, address token, uint256 amount) external;
    function getWithdrawableUSDC(address account) external view returns (uint256);
    function DOMAIN_SEPARATOR() external view returns (bytes32);
    function nonces(address account) external view returns (uint256);
}

interface IReg3 {
    function getUserId(address account) external view returns (uint32);
}

interface IOracle3 {
    function getPerpsMarkPrice(uint16 marketId) external view returns (uint256);
}

interface IERC20min3 {
    function balanceOf(address) external view returns (uint256);
    function approve(address spender, uint256 amount) external returns (bool);
}

interface IEIP5267 {
    function eip712Domain() external view returns (bytes1 fields, string memory name, string memory version, uint256 chainId, address verifyingContract, bytes32 salt, uint256[] memory extensions);
}

struct PlaceOrderParams3 {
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

struct CrossCtx { address a; address b; uint32 c; uint256 d; }
struct IsoCtx { address a; address b; uint32 c; uint16 d; uint256 e; }
struct AdlStep { uint32 a; uint16 b; uint32 c; uint128 d; uint8 e; }
struct RiskMeta { uint8 a; uint8 b; uint256 c; uint8 d; }

contract MockERC1271 {
    function isValidSignature(bytes32, bytes memory) external pure returns (bytes4) {
        return 0x1626ba7e;
    }
}

contract RiseForkPhase2CTest is Test {
    address constant AUTH = 0x0D919DAA3f12AE715744Eb648c00066c5DBd66f0;
    address constant OPERATOR_HUB = 0xf665AbA90b6ac7515D50b12FCB4f350136726734;
    address constant ROUTER = 0xaaDDE0CeA454F2bcB26F46ED54C5709B7Bb34a7E;
    address constant FEE = 0x11541dc387b9C307043ea732127DF92b80bab52b;
    address constant PERPS = 0x53f10fAcFC8965750494E6965F5d6dA39B41d852;
    address constant OM = 0xE03C1D5081eb2d0E6bFd62A949C5b12eFa44F2cD;
    address constant CM = 0x2C03C7d7e2974C6599b6B108879109281ef3F818;
    address constant TM = 0x07DCE641354bBbc93C785f86971ad9f78f676Bd5;
    address constant REG = 0x1238991Cac4E65902C08213e79909A9c813Eebc3;
    address constant ORACLE = 0x8fC4D0Cf74cdF595254cB763d4C05D38Df0e9503;
    address constant USDC = 0xe436820ba0C69702c1d3E601d421c0eF38262739;

    uint256 constant ACCT_PK = 1;
    uint256 constant SGNR_PK = 2;
    address acct;
    address sgnr;
    bytes32 domainSep;

    bytes32 constant REG_TH = keccak256("RegisterSigner(address account,address signer,string message,uint32 expiration,uint48 nonceAnchor,uint8 nonceBitmap)");
    bytes32 constant REV_TH = keccak256("RevokeSigner(address account,address signer,uint48 nonceAnchor,uint8 nonceBitmap)");
    bytes32 constant PS_TH = keccak256("PermitSingle(address account,address operator,uint96 budget,uint32 allowanceExpiry,uint48 nonceAnchor,uint8 nonceBitmap)");
    bytes32 constant WIT_TH = keccak256("VerifyWitness(address account,address target,bytes32 hash,uint48 nonceAnchor,uint8 nonceBitmap,uint32 deadline)");
    bytes32 constant DIS_TH = keccak256("DisablePermission(address account,address signer,uint48 nonceAnchor,uint8 nonceBitmap,uint8 permission)");
    bytes32 constant ENA_TH = keccak256("EnablePermission(address account,address signer,uint48 nonceAnchor,uint8 nonceBitmap,uint8 permission)");
    bytes32 constant ACTION_SEL = keccak256("RISE_PERPS_PLACE_ORDER_V1");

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
        IERC20min3(USDC).approve(CM, amt);
        try ICM3(CM).deposit(user, USDC, amt) {
            ok = true;
        } catch (bytes memory r) {
            emit log_string("FUND: deposit REVERTED");
            emit log_named_bytes("FUND: deposit revert", r);
            ok = false;
        }
        vm.stopPrank();
    }

    function _placeOrderAsRouter(address account, PlaceOrderParams3 memory p)
        internal
        returns (bool ok, bytes memory ret)
    {
        bytes memory cd = abi.encodeWithSelector(bytes4(0xe3ce724f), p);
        cd = abi.encodePacked(cd, account);
        vm.prank(ROUTER);
        (ok, ret) = PERPS.call(cd);
    }

    function _orderHash(uint88 orderData, uint16 builderId, uint16 builderFeeBps, uint64 clientOrderId, uint16 ttlUnits, bool withFeeSlot) internal view returns (bytes32) {
        uint8 headerFlags = 0x01;
        if (builderId != 0) headerFlags |= 0x02;
        if (clientOrderId != 0) headerFlags |= 0x04;
        if (ttlUnits != 0) headerFlags |= 0x10;
        if (withFeeSlot) {
            return keccak256(abi.encode(ACTION_SEL, headerFlags, orderData, builderId, builderFeeBps, clientOrderId, ttlUnits));
        } else {
            return keccak256(abi.encode(ACTION_SEL, headerFlags, orderData, builderId, clientOrderId, ttlUnits));
        }
    }

    function _witnessSig(uint256 pk, bytes32 actionHash, uint48 anchor, uint8 bit, uint32 deadline) internal view returns (bytes memory) {
        bytes32 sh = keccak256(abi.encode(WIT_TH, acct, ROUTER, actionHash, anchor, bit, deadline));
        return _sig(pk, sh);
    }

    // ---------- H-F2-28: verifyWitness dengan signer yang sudah dicabut ----------
    function test_F228_revokedSignerWitness() public {
        uint48 anchor = 1;
        uint32 expiry = uint32(block.timestamp + 30 days);
        uint32 deadline = uint32(block.timestamp + 3600);
        // 1) approveSingle (bit 0) + registerSigner (bit 1)
        bytes32 sh = keccak256(abi.encode(PS_TH, acct, OPERATOR_HUB, uint96(10_000_000000), expiry, anchor, uint8(0)));
        try IAuth3(AUTH).approveSingle(acct, OPERATOR_HUB, 10_000_000000, expiry, anchor, 0, _sig(ACCT_PK, sh)) {
            emit log_string("F228: approveSingle OK");
        } catch (bytes memory r) {
            emit log_string("F228: approveSingle REVERTED - uji tidak informatif");
            emit log_named_bytes("F228: approve revert", r);
            return;
        }
        bytes32 rh = keccak256(abi.encode(REG_TH, acct, sgnr, keccak256(bytes("RISEx session key")), expiry, anchor, uint8(1)));
        try IAuth3(AUTH).registerSigner(acct, sgnr, "RISEx session key", anchor, 1, expiry, _sig(ACCT_PK, rh)) {
            emit log_string("F228: registerSigner OK");
        } catch (bytes memory r) {
            emit log_string("F228: registerSigner REVERTED - uji tidak informatif");
            emit log_named_bytes("F228: register revert", r);
            return;
        }
        // 2) bangun action hash place order kecil m1 (buy limit 200 steps)
        uint256 mark = IOracle3(ORACLE).getPerpsMarkPrice(1);
        uint24 ticks = uint24((mark * 999 / 1000) / 1e17);
        uint88 orderData = (uint88(1) << 70) | (uint88(200) << 38) | (uint88(ticks) << 14) | (uint88(0x22) << 6) | (uint88(1) << 1);
        bytes32 actionHash = _orderHash(orderData, 0, 0, 0, 0, false);
        emit log_named_bytes32("F228: actionHash", actionHash);
        // 3) KONTROL: verifyWitness sebagai ROUTER dengan signer AKTIF (bit 2) - harus OK bila konstruksi benar
        bytes memory sigCtl = _witnessSig(SGNR_PK, actionHash, anchor, 2, deadline);
        vm.prank(ROUTER);
        try IAuth3(AUTH).verifyWitnessSignature(acct, actionHash, anchor, 2, deadline, 2, sigCtl) {
            emit log_string("F228-CONTROL: verifyWitness ACTIVE signer OK (konstruksi benar)");
        } catch (bytes memory r) {
            emit log_string("F228-CONTROL: verifyWitness ACTIVE signer REVERTED - konstruksi/encoding salah, uji revoke tidak informatif");
            emit log_named_bytes("F228-CONTROL: revert", r);
            return;
        }
        // 4) revokeSigner (bit 3)
        bytes32 vh = keccak256(abi.encode(REV_TH, acct, sgnr, anchor, uint8(3)));
        try IAuth3(AUTH).revokeSigner(acct, sgnr, anchor, 3, _sig(ACCT_PK, vh)) {
            emit log_string("F228: revokeSigner OK");
        } catch (bytes memory r) {
            emit log_string("F228: revokeSigner REVERTED - uji tidak informatif");
            emit log_named_bytes("F228: revoke revert", r);
            return;
        }
        emit log_named_uint("F228: signer status after revoke (3=Revoked)", IAuth3(AUTH).getSessionKeyStatus(acct, sgnr));
        emit log_string(IAuth3(AUTH).hasPermission(acct, sgnr, 2) ? "F228: hasPermission(signer,2) after revoke = TRUE" : "F228: hasPermission(signer,2) after revoke = false");
        // 5) UJI INTI: verifyWitness sebagai ROUTER dengan signer yang SUDAH dicabut (bit 4, fresh)
        bytes memory sigRev = _witnessSig(SGNR_PK, actionHash, anchor, 4, deadline);
        vm.prank(ROUTER);
        try IAuth3(AUTH).verifyWitnessSignature(acct, actionHash, anchor, 4, deadline, 2, sigRev) {
            emit log_string("F228: verifyWitness REVOKED signer SUCCEEDS - permit signer dicabut tetap terverifikasi di lapis Authorization (H-F2-28 MEKANISME TERBUKTI; cek apakah router menambah cek status sendiri)");
        } catch (bytes memory r) {
            emit log_string("F228: verifyWitness REVOKED signer REVERTS - lapis Authorization memeriksa status signer (H-F2-28 GUGUR di lapis witness)");
            emit log_named_bytes("F228: revoked-witness revert", r);
        }
    }

    // ---------- H-F2-10: disable/enable permission ----------
    function test_F210_disableEnablePermission() public {
        uint48 anchor = 1;
        uint32 expiry = uint32(block.timestamp + 30 days);
        // verifikasi typehash kandidat vs on-chain
        emit log_named_bytes32("F210: onchain DISABLE_PERMISSION_TYPEHASH", IAuth3(AUTH).DISABLE_PERMISSION_TYPEHASH());
        emit log_named_bytes32("F210: computed DISABLE_PERMISSION_TYPEHASH", DIS_TH);
        emit log_named_bytes32("F210: onchain ENABLE_PERMISSION_TYPEHASH", IAuth3(AUTH).ENABLE_PERMISSION_TYPEHASH());
        emit log_named_bytes32("F210: computed ENABLE_PERMISSION_TYPEHASH", ENA_TH);
        // registerSigner (bit 0)
        bytes32 rh = keccak256(abi.encode(REG_TH, acct, sgnr, keccak256(bytes("RISEx session key")), expiry, anchor, uint8(0)));
        try IAuth3(AUTH).registerSigner(acct, sgnr, "RISEx session key", anchor, 0, expiry, _sig(ACCT_PK, rh)) {
            emit log_string("F210: registerSigner OK");
        } catch (bytes memory r) {
            emit log_string("F210: registerSigner REVERTED - uji tidak informatif");
            emit log_named_bytes("F210: register revert", r);
            return;
        }
        emit log_string(IAuth3(AUTH).hasPermission(acct, sgnr, 2) ? "F210: hasPermission(signer,2) awal = TRUE" : "F210: hasPermission(signer,2) awal = false");
        // disable sebagai SIGNER (bit 1, tanda tangan signer)
        bytes32 dh = keccak256(abi.encode(DIS_TH, acct, sgnr, anchor, uint8(1), uint8(2)));
        try IAuth3(AUTH).disablePermission(acct, sgnr, anchor, 1, 2, _sig(SGNR_PK, dh)) {
            emit log_string("F210: disablePermission as SIGNER OK");
        } catch (bytes memory r) {
            emit log_string("F210: disablePermission as SIGNER REVERTED - asimetri mungkin berbeda dari docs");
            emit log_named_bytes("F210: disable-signer revert", r);
            // coba disable sebagai ACCOUNT (bit 1, tanda tangan akun)
            try IAuth3(AUTH).disablePermission(acct, sgnr, anchor, 1, 2, _sig(ACCT_PK, dh)) {
                emit log_string("F210: disablePermission as ACCOUNT OK (akun juga bisa disable)");
            } catch (bytes memory r2) {
                emit log_string("F210: disablePermission as ACCOUNT JUGA REVERTED - disable tidak bisa diuji, [U]");
                emit log_named_bytes("F210: disable-account revert", r2);
                return;
            }
        }
        emit log_string(IAuth3(AUTH).hasPermission(acct, sgnr, 2) ? "F210: hasPermission(signer,2) sesudah disable = TRUE (disable tidak berpengaruh?!)" : "F210: hasPermission(signer,2) sesudah disable = false (disable bekerja)");
        // enable sebagai SIGNER (bit 2, tanda tangan signer) - harus gagal bila asimetri benar
        bytes32 eh = keccak256(abi.encode(ENA_TH, acct, sgnr, anchor, uint8(2), uint8(2)));
        try IAuth3(AUTH).enablePermission(acct, sgnr, anchor, 2, 2, _sig(SGNR_PK, eh)) {
            emit log_string("F210: enablePermission as SIGNER SUCCEEDS - signer bisa mengaktifkan kembali permission sendiri (H-F2-10 MEKANISME TERBUKTI, ukur dampak)");
            emit log_string(IAuth3(AUTH).hasPermission(acct, sgnr, 2) ? "F210: hasPermission sesudah self-enable = TRUE" : "F210: hasPermission sesudah self-enable = false");
        } catch (bytes memory r) {
            emit log_string("F210: enablePermission as SIGNER REVERTS - asimetri ditegakkan (H-F2-10 GUGUR di lapis enable)");
            emit log_named_bytes("F210: enable-signer revert", r);
            // kontrol: enable sebagai ACCOUNT (bit 3) harus OK
            bytes32 eh2 = keccak256(abi.encode(ENA_TH, acct, sgnr, anchor, uint8(3), uint8(2)));
            try IAuth3(AUTH).enablePermission(acct, sgnr, anchor, 3, 2, _sig(ACCT_PK, eh2)) {
                emit log_string("F210-CONTROL: enablePermission as ACCOUNT OK (kontrol lolos)");
                emit log_string(IAuth3(AUTH).hasPermission(acct, sgnr, 2) ? "F210-CONTROL: hasPermission sesudah account-enable = TRUE" : "F210-CONTROL: hasPermission sesudah account-enable = false");
            } catch (bytes memory r2) {
                emit log_string("F210-CONTROL: enablePermission as ACCOUNT REVERTED - kontrol gagal, hasil enable-signer tidak informatif");
                emit log_named_bytes("F210-CONTROL: enable-account revert", r2);
            }
        }
    }

    // ---------- H-F2-14 lanjutan: panggil langsung entry risk-resolution sebagai EOA acak ----------
    function _probe(bytes4 sel, bytes memory args) internal {
        bytes memory cd = abi.encodePacked(sel, args);
        address attacker = address(0xA77ace0000000000000000000000000000000001);
        vm.prank(attacker);
        (bool ok, bytes memory ret) = PERPS.call(cd);
        if (ok) {
            emit log_named_bytes32("F214: CALL SUCCEEDS", bytes32(sel));
            emit log_named_uint("F214: returndata len", ret.length);
        } else {
            bytes4 first = ret.length >= 4 ? bytes4(ret) : bytes4(0);
            emit log_named_bytes32("F214: revert selector", bytes32(first));
        }
    }

    function test_F214_directCalls() public {
        emit log_string("F214: probe 11 entry risk-resolution sebagai EOA acak (arg nol)");
        // executeCrossRiskResolution((address,address,uint32,uint256),bytes,(uint8,uint8,uint256,uint8))
        _probe(bytes4(0x2a6945bc), abi.encode(CrossCtx(address(0), address(0), 0, 0), bytes(""), RiskMeta(0, 0, 0, 0)));
        // executeIsolatedRiskResolution((address,address,uint32,uint16,uint256),bytes,(uint8,uint8,uint256,uint8))
        _probe(bytes4(0x9a9442c8), abi.encode(IsoCtx(address(0), address(0), 0, 0, 0), bytes(""), RiskMeta(0, 0, 0, 0)));
        // executeRiskResolutionADLStep((uint32,uint16,uint32,uint128,uint8),uint256)
        _probe(bytes4(0x987649f3), abi.encode(AdlStep(0, 0, 0, 0, 0), uint256(0)));
        // executeCrossRiskLiquidationStep(address,uint32,uint16,uint256,address,bool)
        _probe(bytes4(0xba2ecd0e), abi.encode(address(0), uint32(0), uint16(0), uint256(0), address(0), false));
        // executeIsolatedRiskLiquidationStep(address,uint32,uint16,uint256,address,bool)
        _probe(bytes4(0xbd350653), abi.encode(address(0), uint32(0), uint16(0), uint256(0), address(0), false));
        // executeCrossRiskTakeover(address,uint32,address)
        _probe(bytes4(0xdff0351c), abi.encode(address(0), uint32(0), address(0)));
        // executeIsolatedRiskTakeover(address,uint32,uint16,address)
        _probe(bytes4(0xd662952b), abi.encode(address(0), uint32(0), uint16(0), address(0)));
        // executeRiskCancellationStep(address,uint32,uint16,address)
        _probe(bytes4(0xf07709de), abi.encode(address(0), uint32(0), uint16(0), address(0)));
        // resolveCrossAccountRisk(address,uint256,bytes)
        _probe(bytes4(0xf525c412), abi.encode(address(0), uint256(0), bytes("")));
        // resolveIsolatedPositionRisk(address,uint256,bytes)
        _probe(bytes4(0xd299c5bb), abi.encode(address(0), uint256(0), bytes("")));
        // executeCrossRiskPreflight(address) - view, staticcall
        bytes memory cd = abi.encodeWithSelector(bytes4(0xa5a43e3b), address(0));
        (bool ok, bytes memory ret) = PERPS.staticcall(cd);
        emit log_string(ok ? "F214: preflight staticcall OK (returndata di bawah)" : "F214: preflight staticcall REVERT");
        emit log_named_uint("F214: preflight returndata len", ret.length);
    }

    // ---------- H-F2-01/03: verifikasi DOMAIN_SEPARATOR CM/TM + ruang nonce ----------
    function test_F201_domainSeparator() public {
        bytes32 domainTH = keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)");
        bytes32 expCM = keccak256(abi.encode(domainTH, keccak256(bytes("RISEx.CollateralManager")), keccak256(bytes("1")), uint256(4153), CM));
        bytes32 expTM = keccak256(abi.encode(domainTH, keccak256(bytes("RISEx.TokenManager")), keccak256(bytes("1")), uint256(4153), TM));
        bytes32 liveCM = ICM3(CM).DOMAIN_SEPARATOR();
        bytes32 liveTM = ICM3(TM).DOMAIN_SEPARATOR();
        emit log_named_bytes32("F201: expected CM separator", expCM);
        emit log_named_bytes32("F201: live CM separator", liveCM);
        emit log_string(liveCM == expCM ? "F201: CM separator = EIP-712 standar (name RISEx.CollateralManager, v1, 4153, CM)" : "F201: CM separator TIDAK cocok encoding standar - domain memakai skema lain");
        emit log_named_bytes32("F201: expected TM separator", expTM);
        emit log_named_bytes32("F201: live TM separator", liveTM);
        emit log_string(liveTM == expTM ? "F201: TM separator = EIP-712 standar (name RISEx.TokenManager, v1, 4153, TM)" : "F201: TM separator TIDAK cocok encoding standar - domain memakai skema lain");
        // ruang nonce
        emit log_named_uint("F201: CM.nonces(acct)", ICM3(CM).nonces(acct));
        emit log_named_uint("F201: TM.nonces(acct)", ICM3(TM).nonces(acct));
        (uint48 anchor, uint256 bitmap) = IAuth3(AUTH).getNonceState(acct);
        emit log_named_uint("F201: AUTH nonce anchor(acct)", anchor);
        emit log_named_uint("F201: AUTH nonce bitmap(acct)", bitmap);
        // eip712Domain CM/TM
        (bytes1 f1, string memory n1, string memory v1, uint256 c1, address vc1, , ) = IEIP5267(CM).eip712Domain();
        emit log_named_string("F201: CM eip712Domain name", n1);
        emit log_named_string("F201: CM eip712Domain version", v1);
        emit log_named_uint("F201: CM eip712Domain chainId", c1);
        emit log_named_address("F201: CM eip712Domain verifyingContract", vc1);
        emit log_named_uint("F201: CM eip712Domain fields", uint8(f1));
        (bytes1 f2, string memory n2, string memory v2, uint256 c2, address vc2, , ) = IEIP5267(TM).eip712Domain();
        emit log_named_string("F201: TM eip712Domain name", n2);
        emit log_named_string("F201: TM eip712Domain version", v2);
        emit log_named_uint("F201: TM eip712Domain chainId", c2);
        emit log_named_address("F201: TM eip712Domain verifyingContract", vc2);
        emit log_named_uint("F201: TM eip712Domain fields", uint8(f2));
    }

    // ---------- H-F2-12/13: approveBuilderFeeByRouter dengan userId RIIL (setelah funding) ----------
    function test_F212_approveWithRealUserId() public {
        bool funded = _fundPerps(acct, 1_000_000e6);
        emit log_string(funded ? "F212: funding 1.000.000 USDC OK" : "F212: funding GAGAL - uji tidak informatif");
        if (!funded) return;
        uint32 uid = IReg3(REG).getUserId(acct);
        emit log_named_uint("F212: userId riil acct (setelah funding)", uid);
        emit log_named_uint("F212: getMaxBuilderFeeBpsCap", IFee3(FEE).getMaxBuilderFeeBpsCap());
        emit log_named_uint("F212: getBuilderMaxFeeBps(uid,1) sebelum", IFee3(FEE).getBuilderMaxFeeBps(uid, 1));
        vm.prank(ROUTER);
        try IFee3(FEE).approveBuilderFeeByRouter(uid, 1, 300) {
            emit log_string("F212: approveBuilderFeeByRouter(uid,1,300) as ROUTER OK - kontrol lolos");
            emit log_named_uint("F212: getBuilderMaxFeeBps(uid,1) sesudah 300", IFee3(FEE).getBuilderMaxFeeBps(uid, 1));
            vm.prank(ROUTER);
            try IFee3(FEE).approveBuilderFeeByRouter(uid, 1, 5000) {
                emit log_string("F212: approveBuilderFeeByRouter(uid,1,5000) as ROUTER OK - cap 300 TIDAK ditegakkan di approve (H-F2-12 arah TERBUKTI; ukur fee saat fill)");
                emit log_named_uint("F212: getBuilderMaxFeeBps(uid,1) sesudah 5000", IFee3(FEE).getBuilderMaxFeeBps(uid, 1));
            } catch (bytes memory r) {
                emit log_string("F212: approve(uid,1,5000) REVERTS - cap ditegakkan di approve (H-F2-12 GUGUR di lapis approve)");
                emit log_named_bytes("F212: approve-5000 revert", r);
            }
        } catch (bytes memory r) {
            emit log_string("F212: approveBuilderFeeByRouter(uid,1,300) as ROUTER REVERTS - approval butuh prasyarat lain di luar userId (H-F2-12/13 tetap [U])");
            emit log_named_bytes("F212: approve-300 revert", r);
        }
    }

    // ---------- H-F2-22: selfBatchPlacement untuk akun lain ----------
    function test_F222_selfBatch() public {
        address victim = vm.addr(77);
        bool funded = _fundPerps(victim, 1_000_000e6);
        emit log_string(funded ? "F222: funding victim OK" : "F222: funding victim GAGAL - uji tidak informatif");
        if (!funded) return;
        uint256 mark = IOracle3(ORACLE).getPerpsMarkPrice(15);
        uint24 ticks = uint24((mark * 999 / 1000) / 1e17);
        PlaceOrderParams3 memory p = PlaceOrderParams3({
            marketId: 15, sizeSteps: 200, priceTicks: ticks, ttlUnits: 0,
            side: 0, stpMode: 0, orderType: 1, postOnly: true, reduceOnly: false,
            timeInForce: 0, headerVersion: 1, builderId: 0
        });
        // KONTROL: sebagai victim sendiri
        (bool okCtl, bytes memory retCtl) = _placeOrderAsRouter(victim, p);
        emit log_string(okCtl ? "F222-CONTROL: placeOrder sebagai victim OK (encoding benar)" : "F222-CONTROL: placeOrder sebagai victim REVERT - encoding mungkin salah, uji selfBatch tidak informatif");
        if (!okCtl) {
            emit log_named_bytes("F222-CONTROL: revert", retCtl);
            return;
        }
        // UJI: selfBatchPlacement(order victim, victim, 15) sebagai EOA acak
        bytes memory cd = abi.encodeWithSelector(bytes4(0xe73b97fa), p, victim, uint16(15));
        address attacker = address(0xA77ace0000000000000000000000000000000001);
        vm.prank(attacker);
        (bool ok, bytes memory ret) = PERPS.call(cd);
        emit log_string(ok ? "F222: selfBatchPlacement sebagai EOA acak SUCCEEDS - siapa pun bisa menempatkan order batch untuk akun lain (H-F2-22 MEKANISME TERBUKTI; ukur apakah dana korban bisa digerakkan)" : "F222: selfBatchPlacement sebagai EOA acak REVERTS - sender diperiksa (H-F2-22 GUGUR)");
        if (!ok) emit log_named_bytes("F222: selfBatch revert", ret);
        else emit log_named_uint("F222: selfBatch returndata len", ret.length);
    }

    // ---------- H-F2-26: backfill gaps ----------
    function test_F226_backfill() public {
        address account = vm.addr(88);
        (bool okG, bytes memory retG) = PERPS.staticcall(abi.encodeWithSelector(bytes4(0x8264c4b6), uint16(15), account));
        emit log_string(okG ? "F226: getRestingGaps(15,acct) OK" : "F226: getRestingGaps(15,acct) REVERT");
        emit log_named_uint("F226: getRestingGaps returndata len", retG.length);
        if (okG && retG.length >= 32) {
            emit log_named_bytes32("F226: getRestingGaps word0", abi.decode(retG, (bytes32)));
        }
        address attacker = address(0xA77ace0000000000000000000000000000000001);
        vm.prank(attacker);
        (bool ok, bytes memory ret) = PERPS.call(abi.encodeWithSelector(bytes4(0xd1c2ad97), account, uint16(15)));
        emit log_string(ok ? "F226: backfillRestingGaps sebagai EOA acak SUCCEEDS" : "F226: backfillRestingGaps sebagai EOA acak REVERTS");
        if (!ok) emit log_named_bytes("F226: backfill revert", ret);
        else emit log_named_uint("F226: backfill returndata len", ret.length);
        (bool okG2, bytes memory retG2) = PERPS.staticcall(abi.encodeWithSelector(bytes4(0x8264c4b6), uint16(15), account));
        emit log_named_uint("F226: getRestingGaps returndata len sesudah backfill", okG2 ? retG2.length : 0);
        if (okG2 && retG2.length >= 32) {
            emit log_named_bytes32("F226: getRestingGaps word0 sesudah", abi.decode(retG2, (bytes32)));
        }
    }

    // ---------- H-F2-09: ERC1271 witness ----------
    function test_F209_erc1271() public {
        MockERC1271 mock = new MockERC1271();
        emit log_named_address("F209: mock ERC1271 wallet", address(mock));
        uint48 anchor = 1;
        uint32 deadline = uint32(block.timestamp + 3600);
        bytes32 actionHash = keccak256("test-action-hash");
        address randomSigner = address(0xA77ace0000000000000000000000000000000001);
        // varian A: (mock, randomSigner)
        vm.prank(ROUTER);
        (bool okA, bytes memory retA) = AUTH.call(
            abi.encodeWithSelector(bytes4(0x4c579318), address(mock), randomSigner, actionHash, anchor, uint8(0), deadline, uint8(2), bytes("0x1234"))
        );
        emit log_string(okA ? "F209-A: verifyWitnessSignatureERC1271(mock, randomSigner) SUCCEEDS - saksi ERC1271 non-terdaftar diterima bila isValidSignature magic (H-F2-09 MEKANISME TERBUKTI di lapis witness; dampak riil tergantung dompet korban)" : "F209-A: verifyWitnessSignatureERC1271(mock, randomSigner) REVERTS");
        if (!okA) emit log_named_bytes("F209-A: revert", retA);
        // varian B: (mock, mock) - bila varian A gagal karena argumen kedua harus = wallet
        if (!okA) {
            vm.prank(ROUTER);
            (bool okB, bytes memory retB) = AUTH.call(
                abi.encodeWithSelector(bytes4(0x4c579318), address(mock), address(mock), actionHash, anchor, uint8(1), deadline, uint8(2), bytes("0x1234"))
            );
            emit log_string(okB ? "F209-B: verifyWitnessSignatureERC1271(mock, mock) SUCCEEDS - saksi ERC1271 diterima bila isValidSignature magic" : "F209-B: verifyWitnessSignatureERC1271(mock, mock) JUGA REVERTS - lapis witness memeriksa lebih dari isValidSignature (H-F2-09 GUGUR di lapis witness)");
            if (!okB) emit log_named_bytes("F209-B: revert", retB);
        }
    }
}
