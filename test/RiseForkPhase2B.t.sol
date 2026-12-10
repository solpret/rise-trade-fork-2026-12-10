// SPDX-License-Identifier: MIT
// RISE Trade fase-2 batch B — view-probe + gate (U-15, H-F2-14, H-F2-02, H-F2-27,
// H-F2-05, H-F2-19, U-6). Fork mainnet read-only; semua akun kunci uji.
// TIDAK ada dana live, TIDAK ada tx mainnet, TIDAK ada submit/kontak tim.
pragma solidity ^0.8.20;

import "forge-std/Test.sol";

interface IAuthB {
    function approveSingle(address account, address operator, uint96 budget, uint32 allowanceExpiry, uint48 nonceAnchor, uint8 nonceBitmap, bytes calldata signature) external;
    function getAllowance(address account, address operator) external view returns (uint96 budget, uint32 expiry);
    function lockdownAllowance(address operator) external;
}

interface IPerpsCfgB {
    function getMarketConfig(uint16 marketId) external view returns (bytes memory);
}

interface IOracleB {
    function getPerpsMarkPrice(uint16 marketId) external view returns (uint256);
}

interface IERC20minB {
    function balanceOf(address) external view returns (uint256);
    function approve(address spender, uint256 amount) external returns (bool);
}

interface ICMB {
    function deposit(address account, address token, uint256 amount) external;
    function getTokenBalance(address account, address token) external view returns (int256);
}

interface IEIP712B {
    function eip712Domain() external view returns (bytes1 fields, string memory name, string memory version, uint256 chainId, address verifyingContract, bytes32 salt, uint256[] memory extensions);
    function DOMAIN_SEPARATOR() external view returns (bytes32);
}

contract RiseForkPhase2BTest is Test {
    address constant AUTH = 0x0D919DAA3f12AE715744Eb648c00066c5DBd66f0;
    address constant OPERATOR_HUB = 0xf665AbA90b6ac7515D50b12FCB4f350136726734;
    address constant ROUTER = 0xaaDDE0CeA454F2bcB26F46ED54C5709B7Bb34a7E;
    address constant FEE = 0x11541dc387b9C307043ea732127DF92b80bab52b;
    address constant PERPS = 0x53f10fAcFC8965750494E6965F5d6dA39B41d852;
    address constant OM = 0xE03C1D5081eb2d0E6bFd62A949C5b12eFa44F2cD;
    address constant CM = 0x2C03C7d7e2974C6599b6B108879109281ef3F818;
    address constant TM = 0x07DCE641354bBbc93C785f86971ad9f78f676Bd5;
    address constant AM = 0x1BEe39C01907E3018b7ec2021Cf73F70541b36cC;
    address constant ORACLE = 0x8fC4D0Cf74cdF595254cB763d4C05D38Df0e9503;
    address constant USDC = 0xe436820ba0C69702c1d3E601d421c0eF38262739;

    uint256 constant ACCT_PK = 1;
    address acct;
    bytes32 domainSep;

    bytes32 constant PS_TH = keccak256("PermitSingle(address account,address operator,uint96 budget,uint32 allowanceExpiry,uint48 nonceAnchor,uint8 nonceBitmap)");
    bytes32 constant EIP1967_IMPL_SLOT = 0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc;

    struct PlaceOrderParams {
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

    function setUp() public {
        uint256 forkBlock = vm.envUint("FORK_BLOCK");
        vm.createSelectFork(vm.envString("RISE_RPC"), forkBlock);
        acct = vm.addr(ACCT_PK);
        domainSep = keccak256(abi.encode(
            keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)"),
            keccak256(bytes("RISEx")), keccak256(bytes("1")), uint256(4153), AUTH));
        emit log_named_uint("F2B forkBlock", forkBlock);
    }

    function _digest(bytes32 structHash) internal view returns (bytes32) {
        return keccak256(abi.encodePacked("\x19\x01", domainSep, structHash));
    }

    function _sig(uint256 pk, bytes32 structHash) internal view returns (bytes memory) {
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(pk, _digest(structHash));
        return abi.encodePacked(r, s, v);
    }

    function _word(bytes memory b, uint256 off) internal pure returns (uint256 w) {
        require(b.length >= off + 32, "word OOB");
        assembly { w := mload(add(add(b, 32), off)) }
    }

    function _placeOrderAsRouter(address account, PlaceOrderParams memory p)
        internal
        returns (bool ok, bytes memory ret)
    {
        bytes memory cd = abi.encodeWithSelector(bytes4(0xe3ce724f), p);
        cd = abi.encodePacked(cd, account);
        vm.prank(ROUTER);
        (ok, ret) = PERPS.call(cd);
    }

    function _fundPerps(address user, uint256 amt) internal returns (bool ok) {
        deal(USDC, user, amt);
        vm.startPrank(user);
        IERC20minB(USDC).approve(CM, amt);
        try ICMB(CM).deposit(user, USDC, amt) {
            ok = true;
        } catch (bytes memory r) {
            emit log_string("FUND: deposit REVERTED");
            emit log_named_bytes("FUND: deposit revert", r);
            ok = false;
        }
        vm.stopPrank();
    }

    function _approve(uint8 bitmap) internal returns (bool) {
        uint48 anchor = 1;
        uint32 expiry = uint32(block.timestamp + 30 days);
        uint96 budget = 10_000_000000;
        bytes32 sh = keccak256(abi.encode(PS_TH, acct, OPERATOR_HUB, budget, expiry, anchor, bitmap));
        try IAuthB(AUTH).approveSingle(acct, OPERATOR_HUB, budget, expiry, anchor, bitmap, _sig(ACCT_PK, sh)) {
            return true;
        } catch (bytes memory r) {
            emit log_named_bytes("F2-05: approveSingle revert", r);
            return false;
        }
    }

    // ---------- U-15: impl slot proxy PerpsManager ----------
    function test_U15_implSlot() public {
        bytes32 slotVal = vm.load(PERPS, EIP1967_IMPL_SLOT);
        address liveImpl = address(uint160(uint256(slotVal)));
        emit log_named_address("F2-15: impl docs (worker-c-docs)", 0xcaf6aDEAC43c0Ef2eD512e596C63A3d5Ce5f7B7F);
        emit log_named_address("F2-15: impl analysis.json (9 Des)", 0xe24d8970A1F9a440D8A9a651EdFA66d10d6dcb59);
        emit log_named_address("F2-15: impl live (vm.load EIP1967 slot)", liveImpl);
        emit log_named_bytes32("F2-15: slot raw", slotVal);
        if (liveImpl == 0xcaf6aDEAC43c0Ef2eD512e596C63A3d5Ce5f7B7F) {
            emit log_string("F2-15: live == DOCS impl (0xcaf6aDEA...)");
        } else if (liveImpl == 0xe24d8970A1F9a440D8A9a651EdFA66d10d6dcb59) {
            emit log_string("F2-15: live == ANALYSIS impl (0xe24d8970...)");
        } else {
            emit log_string("F2-15: live == NEITHER docs nor analysis (impl ketiga / upgrade lain)");
        }
    }

    // ---------- H-F2-14 gate (AccessManager) ----------
    function _f214_probe(address target, bytes4 sel, address randomEOA) internal {
        emit log_named_address("F2-14: target", target);
        emit log_named_bytes32("F2-14: selector", bytes32(sel));
        (bool okRole, bytes memory retRole) = AM.staticcall(
            abi.encodeWithSignature("getTargetFunctionRole(address,bytes4)", target, sel));
        if (okRole && retRole.length >= 32) {
            emit log_named_uint("F2-14: getTargetFunctionRole", uint64(_word(retRole, 0)));
        } else {
            emit log_string("F2-14: getTargetFunctionRole REVERTED/empty");
            if (!okRole) emit log_named_bytes("F2-14: role revertdata", retRole);
        }
        (bool okCall, bytes memory retCall) = AM.staticcall(
            abi.encodeWithSignature("canCall(address,address,bytes4)", randomEOA, target, sel));
        if (okCall && retCall.length >= 64) {
            bool immediate = _word(retCall, 0) != 0;
            uint32 delay = uint32(_word(retCall, 32));
            emit log_string(immediate ? "F2-14: canCall RANDOM EOA = TRUE" : "F2-14: canCall RANDOM EOA = false");
            emit log_named_uint("F2-14: canCall delay", delay);
        } else {
            emit log_string("F2-14: canCall REVERTED/empty");
            if (!okCall) emit log_named_bytes("F2-14: canCall revertdata", retCall);
        }
    }

    function test_HF214_gate() public {
        address randomEOA = makeAddr("f214random");
        emit log_named_address("F2-14: random EOA caller", randomEOA);
        bytes4[11] memory risk = [
            bytes4(0x2a6945bc), bytes4(0x9a9442c8), bytes4(0x987649f3), bytes4(0xba2ecd0e),
            bytes4(0xbd350653), bytes4(0xdff0351c), bytes4(0xd662952b), bytes4(0xf07709de),
            bytes4(0xa5a43e3b), bytes4(0xf525c412), bytes4(0xd299c5bb)
        ];
        for (uint256 i = 0; i < risk.length; i++) {
            _f214_probe(PERPS, risk[i], randomEOA);
        }
        bytes4[3] memory fc = [bytes4(0xba385c10), bytes4(0x784584b7), bytes4(0xbb08aff3)];
        for (uint256 i = 0; i < fc.length; i++) {
            _f214_probe(PERPS, fc[i], randomEOA);
        }
        _f214_probe(FEE, bytes4(0x2e93ac7b), randomEOA); // setMaxBuilderFeeBpsCap
        _f214_probe(FEE, bytes4(0xe6c717aa), randomEOA); // approveBuilderFeeByRouter
        emit log_string("F2-14: selesai - canCall=false untuk EOA acak berarti gate AccessManager ADA di lapis itu (bukan bukti gate di lapis lain)");
    }

    // ---------- H-F2-02: domain CM vs TM ----------
    function _f202_domain(address target, string memory label) internal {
        emit log_named_string("F2-02: kontrak", label);
        emit log_named_address("F2-02: alamat", target);
        try IEIP712B(target).eip712Domain() returns (
            bytes1 fields, string memory name, string memory version,
            uint256 chainId, address verifyingContract, bytes32 salt, uint256[] memory extensions
        ) {
            emit log_named_uint("F2-02: fields (bytes1 as uint)", uint8(fields));
            emit log_named_string("F2-02: name", name);
            emit log_named_string("F2-02: version", version);
            emit log_named_uint("F2-02: chainId", chainId);
            emit log_named_address("F2-02: verifyingContract", verifyingContract);
            emit log_named_bytes32("F2-02: salt", salt);
            emit log_named_uint("F2-02: extensions length", extensions.length);
        } catch (bytes memory r) {
            emit log_string("F2-02: eip712Domain REVERTED");
            emit log_named_bytes("F2-02: eip712Domain revert", r);
        }
        try IEIP712B(target).DOMAIN_SEPARATOR() returns (bytes32 ds) {
            emit log_named_bytes32("F2-02: DOMAIN_SEPARATOR", ds);
        } catch (bytes memory r) {
            emit log_string("F2-02: DOMAIN_SEPARATOR REVERTED");
            emit log_named_bytes("F2-02: DOMAIN_SEPARATOR revert", r);
        }
    }

    function test_HF202_domain() public {
        _f202_domain(CM, "CollateralManager");
        _f202_domain(TM, "TokenManager");
        bytes32 dsCM;
        bytes32 dsTM;
        try IEIP712B(CM).DOMAIN_SEPARATOR() returns (bytes32 d) { dsCM = d; } catch {}
        try IEIP712B(TM).DOMAIN_SEPARATOR() returns (bytes32 d) { dsTM = d; } catch {}
        if (dsCM != bytes32(0) && dsCM == dsTM) {
            emit log_string("F2-02: DOMAIN_SEPARATOR CM == TM (SAMA) - replay lintas kontrak dimungkinkan di lapis domain");
        } else if (dsCM != bytes32(0)) {
            emit log_string("F2-02: DOMAIN_SEPARATOR CM != TM (BERBEDA) - replay lintas kontrak GUGUR di lapis domain");
        } else {
            emit log_string("F2-02: DOMAIN_SEPARATOR tidak terbaca - [U]");
        }
    }

    // ---------- H-F2-27: probe selector tak bernama ----------
    function _f227_probe(address target, bytes4 sel, bytes memory extra) internal {
        bytes memory cd = abi.encodePacked(sel, extra);
        (bool ok, bytes memory ret) = target.staticcall(cd);
        emit log_named_address("F2-27: target", target);
        emit log_named_bytes32("F2-27: selector", bytes32(sel));
        emit log_named_uint("F2-27: calldata length", cd.length);
        emit log_string(ok ? "F2-27: staticcall OK" : "F2-27: staticcall REVERTED");
        emit log_named_uint("F2-27: returndata length", ret.length);
        if (ret.length >= 32) emit log_named_bytes32("F2-27: returndata word0", bytes32(_word(ret, 0)));
        if (ret.length >= 4 && !ok) emit log_named_bytes("F2-27: revertdata", ret);
    }

    function test_HF227_probe() public {
        _f227_probe(OPERATOR_HUB, bytes4(0xb0f479a1), "");
        _f227_probe(PERPS, bytes4(0x15182c29), "");
        _f227_probe(PERPS, bytes4(0x2e6ee402), "");
        _f227_probe(PERPS, bytes4(0x36d76f36), "");
        _f227_probe(PERPS, bytes4(0xe95c7c31), "");
        _f227_probe(OM, bytes4(0x21398596), "");
        _f227_probe(OM, bytes4(0x6f4d2b3b), "");
        _f227_probe(CM, bytes4(0x572b6c05), "");
        _f227_probe(CM, bytes4(0x572b6c05), abi.encode(address(0))); // kandidat isTrustedForwarder(address)
        _f227_probe(CM, bytes4(0x5cd8a76b), "");
        emit log_string("F2-27: selesai - selector yang tidak teridentifikasi tetap [U]");
    }

    // ---------- H-F2-05: lockdownAllowance sebagai pihak lain ----------
    function _f205_tryLockdown(address caller, string memory label, uint8 bitmap) internal {
        if (!_approve(bitmap)) {
            emit log_named_string("F2-05: approve gagal sebelum probe", label);
            return;
        }
        (uint96 b0, ) = IAuthB(AUTH).getAllowance(acct, OPERATOR_HUB);
        emit log_named_uint("F2-05: budget sebelum probe", b0);
        vm.prank(caller);
        try IAuthB(AUTH).lockdownAllowance(OPERATOR_HUB) {
            emit log_named_string("F2-05: lockdownAllowance OK sebagai", label);
        } catch (bytes memory r) {
            emit log_named_string("F2-05: lockdownAllowance REVERT sebagai", label);
            emit log_named_bytes("F2-05: revertdata", r);
        }
        (uint96 b1, ) = IAuthB(AUTH).getAllowance(acct, OPERATOR_HUB);
        emit log_named_uint("F2-05: budget sesudah probe", b1);
    }

    function test_HF205_lockdown() public {
        address randomEOA = makeAddr("f205random");
        _f205_tryLockdown(randomEOA, "EOA acak", 0);
        _f205_tryLockdown(OPERATOR_HUB, "OPERATOR_HUB", 1);
        _f205_tryLockdown(acct, "pemilik allowance (kontrol, harus OK)", 2);
        emit log_string("F2-05: selesai - bila hanya pemilik yang OK maka H-F2-05 GUGUR");
    }

    // ---------- H-F2-19: forceCancel sebagai EOA acak ----------
    function _f219_try(address target, bytes memory cd, string memory label, address attacker) internal {
        vm.prank(attacker);
        (bool ok, bytes memory ret) = target.call(cd);
        emit log_named_string("F2-19: forceCancel probe", label);
        emit log_string(ok ? "F2-19: OK (SUCCEEDS)" : "F2-19: REVERT");
        if (!ok) emit log_named_bytes("F2-19: revertdata", ret);
    }

    // Place resting buy korban di m15; kembalikan (orderId hasil decode, placed).
    function _f219_placeRestingBuy(address victim) internal returns (uint40 orderId, bool placed) {
        if (!_fundPerps(victim, 1_000_000e6)) {
            emit log_string("F2-19: funding korban gagal - uji [U]");
            return (0, false);
        }
        // Baca config m15 (offset raw terverifikasi run 4)
        (bool okCfg, bytes memory rawCfg) = PERPS.staticcall(abi.encodeWithSignature("getMarketConfig(uint16)", uint16(15)));
        if (!okCfg || rawCfg.length < 384) {
            emit log_string("F2-19: getMarketConfig gagal - uji [U]");
            return (0, false);
        }
        uint64 stepPrice = uint64(_word(rawCfg, 320));
        uint32 maxStep = uint32(_word(rawCfg, 224));
        uint256 mark = IOracleB(ORACLE).getPerpsMarkPrice(15);
        uint24 ticks = uint24((mark * 999 / 1000) / stepPrice);
        uint32 probeSize = maxStep < 100_000 ? maxStep : 100_000;
        PlaceOrderParams memory buy = PlaceOrderParams({
            marketId: 15, sizeSteps: probeSize, priceTicks: ticks, ttlUnits: 0,
            side: 0, stpMode: 0, orderType: 1, postOnly: true, reduceOnly: false,
            timeInForce: 0, headerVersion: 1, builderId: 0
        });
        (bool okBuy, bytes memory retBuy) = _placeOrderAsRouter(victim, buy);
        emit log_string(okBuy ? "F2-19: resting buy korban placed" : "F2-19: resting buy korban FAILED");
        if (!okBuy) {
            emit log_named_bytes("F2-19: maker buy revert", retBuy);
            emit log_string("F2-19: tanpa order resting, uji force-cancel tidak informatif - [U]");
            return (0, false);
        }
        emit log_named_uint("F2-19: placeOrder return length", retBuy.length);
        if (retBuy.length >= 32) {
            orderId = uint40(_word(retBuy, 0));
            emit log_named_uint("F2-19: placeOrder return word0 (kandidat orderId)", _word(retBuy, 0));
            emit log_named_uint("F2-19: orderId kandidat (uint40 word0)", orderId);
        }
        if (retBuy.length >= 64) emit log_named_uint("F2-19: placeOrder return word1", _word(retBuy, 32));
        return (orderId, true);
    }

    function _f219_probes(address victim, uint40 orderId, address attacker) internal {
        // Probe forceCancelOrder dengan orderId hasil decode + 0/1
        _f219_try(PERPS, abi.encodeWithSelector(bytes4(0xba385c10), victim, uint16(15), orderId), "forceCancelOrder(decodedId)", attacker);
        _f219_try(PERPS, abi.encodeWithSelector(bytes4(0xba385c10), victim, uint16(15), uint40(0)), "forceCancelOrder(0)", attacker);
        _f219_try(PERPS, abi.encodeWithSelector(bytes4(0xba385c10), victim, uint16(15), uint40(1)), "forceCancelOrder(1)", attacker);
        // Probe forceCancelOrders(market, array)
        uint40[] memory ids = new uint40[](1);
        ids[0] = orderId;
        _f219_try(PERPS, abi.encodeWithSelector(bytes4(0x784584b7), victim, uint16(15), ids), "forceCancelOrders(market,[decodedId])", attacker);
        uint40[] memory emptyIds = new uint40[](0);
        _f219_try(PERPS, abi.encodeWithSelector(bytes4(0x784584b7), victim, uint16(15), emptyIds), "forceCancelOrders(market,[])", attacker);
        // Probe forceCancelOrders(account) tanpa orderId
        _f219_try(PERPS, abi.encodeWithSelector(bytes4(0xbb08aff3), victim), "forceCancelOrders(account)", attacker);
        emit log_string("F2-19: selesai - bila semua revert dengan gate maka H-F2-19 GUGUR");
    }

    function test_HF219_forceCancel() public {
        address victim = makeAddr("f219victim");
        address attacker = makeAddr("f219attacker");
        emit log_named_address("F2-19: victim", victim);
        emit log_named_address("F2-19: attacker (EOA acak)", attacker);
        (uint40 orderId, bool placed) = _f219_placeRestingBuy(victim);
        if (!placed) return;
        _f219_probes(victim, orderId, attacker);
    }

    // ---------- U-6: field-11 getMarketConfig(15) ----------
    function test_U6_field11() public {
        (bool okCfg, bytes memory rawCfg) = PERPS.staticcall(abi.encodeWithSignature("getMarketConfig(uint16)", uint16(15)));
        if (!okCfg) {
            emit log_string("F2-U6: getMarketConfig(15) REVERTED - [U]");
            return;
        }
        emit log_named_uint("F2-U6: raw length", rawCfg.length);
        emit log_named_uint("F2-U6: oiLimitSteps", uint32(_word(rawCfg, 256)));
        emit log_named_uint("F2-U6: stepSize", uint64(_word(rawCfg, 288)));
        emit log_named_uint("F2-U6: stepPrice", uint64(_word(rawCfg, 320)));
        uint256 f11 = _word(rawCfg, 352);
        emit log_named_uint("F2-U6: field-11 (word 352)", f11);
        if (f11 == 3125) {
            emit log_string("F2-U6: field-11 == 3125 (nilai run awal)");
        } else if (f11 == 50000) {
            emit log_string("F2-U6: field-11 == 50000 (nilai run 4)");
        } else {
            emit log_string("F2-U6: field-11 NILAI BARU, bukan 3125 maupun 50000 (dinamis, arti tetap [U])");
        }
    }
}
