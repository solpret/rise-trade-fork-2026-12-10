// SPDX-License-Identifier: MIT
// Worker E lanjutan — RISE Trade pass-1 (TERBATAS), fork mainnet lokal.
// H-C-01 murni (revoke -> consume TANPA lockdown), H-C-11 (cap builder fee),
// H-C-09 (upper bound OI + isi-sampai-batas).
// TIDAK ada dana live, TIDAK ada tx mainnet. Semua akun adalah kunci uji fork.
// Fork: vm.createFork("https://rpc.risechain.com", FORK_BLOCK) — block = latest-32 saat run.
pragma solidity ^0.8.20;

import "forge-std/Test.sol";

interface IAuth2 {
    function registerSigner(address account, address signer, string calldata message, uint48 nonceAnchor, uint8 nonceBitmap, uint32 expiration, bytes calldata accountSignature) external;
    function revokeSigner(address account, address signer, uint48 nonceAnchor, uint8 nonceBitmap, bytes calldata accountSignature) external;
    function approveSingle(address account, address operator, uint96 budget, uint32 allowanceExpiry, uint48 nonceAnchor, uint8 nonceBitmap, bytes calldata signature) external;
    function getAllowance(address account, address operator) external view returns (uint96 budget, uint32 expiry);
    function getSessionKeyStatus(address account, address signer) external view returns (uint8);
    function hasPermission(address account, address signer, uint8 permission) external view returns (bool);
    function consumeAllowanceOnBehalf(address account, address operator, uint8 permission, uint256 amount) external;
}

interface IFee2 {
    function getMaxBuilderFeeBpsCap() external view returns (uint16);
    function getBuilderMaxFeeBps(uint32 a, uint16 b) external view returns (uint16);
    function approveBuilderFeeByRouter(uint32 a, uint16 b, uint16 c) external;
}

interface IPerps2 {
    function getTotalMarkets() external view returns (uint16);
    function getOpenInterest(uint16 marketId) external view returns (uint256);
    function getOpenInterestUpperBound(uint16 marketId) external view returns (uint256);
}

struct MarketConfig10 {
    string name;
    address quote;
    bool unlocked;
    uint8 maxLeverage;
    uint80 maintenanceMarginFactor;
    uint32 minOrderStep;
    uint32 maxOrderStep;
    uint32 oiLimitSteps;
    uint64 stepSize;
    uint64 stepPrice;
}

interface IPerpsCfg {
    function getMarketConfig(uint16 marketId) external view returns (MarketConfig10 memory);
}

struct Cfg {
    uint32 minStep;
    uint32 maxStep;
    uint32 oiLimit;
    uint64 stepSize;
    uint64 stepPrice;
}

interface ICM2 {
    function deposit(address account, address token, uint256 amount) external;
    function withdraw(address account, address token, uint256 amount) external;
    function getTokenBalance(address account, address token) external view returns (int256);
    function getWithdrawableUSDC(address account) external view returns (uint256);
}

interface IReg2 {
    function getUserId(address account) external view returns (uint32);
}

interface IOracle2 {
    function getPerpsMarkPrice(uint16 marketId) external view returns (uint256);
}

interface IERC20min2 {
    function balanceOf(address) external view returns (uint256);
    function approve(address spender, uint256 amount) external returns (bool);
}

interface IOM2 {
    function pumpForUser(address protocol, uint16 marketId, uint32 userId, uint32 maxOrders, uint32 maxSegments) external;
    function mayHaveProjectedFills(address protocol, uint16 marketId, uint32 userId) external view returns (bool);
}

contract RiseForkPhase2Test is Test {
    address constant AUTH = 0x0D919DAA3f12AE715744Eb648c00066c5DBd66f0;
    address constant OPERATOR_HUB = 0xf665AbA90b6ac7515D50b12FCB4f350136726734;
    address constant ROUTER = 0xaaDDE0CeA454F2bcB26F46ED54C5709B7Bb34a7E;
    address constant FEE = 0x11541dc387b9C307043ea732127DF92b80bab52b;
    address constant PERPS = 0x53f10fAcFC8965750494E6965F5d6dA39B41d852;
    address constant CM = 0x2C03C7d7e2974C6599b6B108879109281ef3F818;
    address constant REG = 0x1238991Cac4E65902C08213e79909A9c813Eebc3;
    address constant OM = 0xE03C1D5081eb2d0E6bFd62A949C5b12eFa44F2cD;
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

    function _word(bytes memory b, uint256 off) internal pure returns (uint256 w) {
        require(b.length >= off + 32, "word OOB");
        assembly { w := mload(add(add(b, 32), off)) }
    }

    function _placeOrderAsRouter(address account, PlaceOrderParams memory p)
        internal
        returns (bool ok, bytes memory ret)
    {
        bytes memory cd = abi.encodeWithSelector(
            bytes4(0xe3ce724f),
            p
        );
        cd = abi.encodePacked(cd, account);
        vm.prank(ROUTER);
        (ok, ret) = PERPS.call(cd);
    }

    function _fundPerps(address user, uint256 amt) internal returns (bool ok) {
        deal(USDC, user, amt);
        vm.startPrank(user);
        IERC20min2(USDC).approve(CM, amt);
        try ICM2(CM).deposit(user, USDC, amt) {
            ok = true;
        } catch (bytes memory r) {
            emit log_string("FUND: deposit REVERTED");
            emit log_named_bytes("FUND: deposit revert", r);
            ok = false;
        }
        vm.stopPrank();
    }

    // ---------- H-C-01 MURNI: revoke -> consume TANPA lockdownAllowance ----------
    function test_HC01_consumeAfterRevokeNoLockdown() public {
        uint48 anchor = 1;
        uint32 expiry = uint32(block.timestamp + 30 days);
        uint96 budget = 10_000_000000; // 10.000 USDC (6 desimal) - budget uji, BUKAN dana korban
        // 1) approveSingle (bit 0)
        bytes32 sh = keccak256(abi.encode(PS_TH, acct, OPERATOR_HUB, budget, expiry, anchor, uint8(0)));
        try IAuth2(AUTH).approveSingle(acct, OPERATOR_HUB, budget, expiry, anchor, 0, _sig(ACCT_PK, sh)) {
            emit log_string("HC01-PURE: approveSingle OK");
        } catch (bytes memory r) {
            emit log_string("HC01-PURE: approveSingle REVERTED - uji tidak informatif");
            emit log_named_bytes("HC01-PURE: approve revert", r);
            return;
        }
        // 2) registerSigner (bit 1)
        bytes32 rh = keccak256(abi.encode(REG_TH, acct, sgnr, keccak256(bytes("RISEx session key")), expiry, anchor, uint8(1)));
        try IAuth2(AUTH).registerSigner(acct, sgnr, "RISEx session key", anchor, 1, expiry, _sig(ACCT_PK, rh)) {
            emit log_string("HC01-PURE: registerSigner OK");
        } catch (bytes memory r) {
            emit log_string("HC01-PURE: registerSigner REVERTED - uji tidak informatif");
            emit log_named_bytes("HC01-PURE: register revert", r);
            return;
        }
        // 3) KONTROL: consume 100 USDC sebagai ROUTER SEBELUM revoke (harus berhasil bila jalur valid)
        address callerWorks = address(0);
        vm.prank(ROUTER);
        try IAuth2(AUTH).consumeAllowanceOnBehalf(acct, OPERATOR_HUB, 2, 100_000000) {
            emit log_string("HC01-PURE: consume BEFORE revoke via ROUTER OK (kontrol lolos)");
            callerWorks = ROUTER;
        } catch (bytes memory r) {
            emit log_string("HC01-PURE: consume BEFORE revoke via ROUTER REVERTED");
            emit log_named_bytes("HC01-PURE: control router revert", r);
            vm.prank(OPERATOR_HUB);
            try IAuth2(AUTH).consumeAllowanceOnBehalf(acct, OPERATOR_HUB, 2, 100_000000) {
                emit log_string("HC01-PURE: consume BEFORE revoke via OPERATOR_HUB OK (kontrol lolos)");
                callerWorks = OPERATOR_HUB;
            } catch (bytes memory r2) {
                emit log_string("HC01-PURE: consume BEFORE revoke via OPERATOR_HUB JUGA REVERTED - jalur consume butuh prasyarat lain, uji revoke tidak informatif");
                emit log_named_bytes("HC01-PURE: control operator revert", r2);
                return;
            }
        }
        (uint96 bCtl, ) = IAuth2(AUTH).getAllowance(acct, OPERATOR_HUB);
        emit log_named_uint("HC01-PURE: allowance budget after control consume (expect 9900 USDC)", bCtl);
        // 4) revokeSigner (bit 2)
        bytes32 vh = keccak256(abi.encode(REV_TH, acct, sgnr, anchor, uint8(2)));
        try IAuth2(AUTH).revokeSigner(acct, sgnr, anchor, 2, _sig(ACCT_PK, vh)) {
            emit log_string("HC01-PURE: revokeSigner OK");
        } catch (bytes memory r) {
            emit log_string("HC01-PURE: revokeSigner REVERTED - uji tidak informatif");
            emit log_named_bytes("HC01-PURE: revoke revert", r);
            return;
        }
        emit log_named_uint("HC01-PURE: signer status after revoke (3=Revoked)", IAuth2(AUTH).getSessionKeyStatus(acct, sgnr));
        emit log_string(IAuth2(AUTH).hasPermission(acct, sgnr, 2) ? "HC01-PURE: hasPermission(signer,2) after revoke = TRUE" : "HC01-PURE: hasPermission(signer,2) after revoke = false");
        (uint96 b1, uint32 e1) = IAuth2(AUTH).getAllowance(acct, OPERATOR_HUB);
        emit log_named_uint("HC01-PURE: allowance budget AFTER revoke (tanpa lockdown)", b1);
        emit log_named_uint("HC01-PURE: allowance expiry AFTER revoke", e1);
        // 5) UJI INTI: consume 100 USDC sesudah revoke, TANPA lockdownAllowance
        vm.prank(callerWorks);
        try IAuth2(AUTH).consumeAllowanceOnBehalf(acct, OPERATOR_HUB, 2, 100_000000) {
            (uint96 b2, ) = IAuth2(AUTH).getAllowance(acct, OPERATOR_HUB);
            emit log_string("HC01-PURE: consume AFTER revoke SUCCEEDS - allowance bisa dipakai sesudah revoke (mekanisme TERBUKTI, cek by-design di docs/Cantina)");
            emit log_named_uint("HC01-PURE: allowance budget after post-revoke consume", b2);
        } catch (bytes memory r) {
            emit log_string("HC01-PURE: consume AFTER revoke REVERTS - revoke mematikan spending meski nilai allowance bertahan (H-C-01 GUGUR di lapis consume)");
            emit log_named_bytes("HC01-PURE: post-revoke consume revert", r);
        }
    }

    // ---------- H-C-11: cap builder fee 300 - enforced di approval? ----------
    function test_HC11_builderFeeCap() public {
        emit log_named_uint("HC11: getMaxBuilderFeeBpsCap", IFee2(FEE).getMaxBuilderFeeBpsCap());
        emit log_named_uint("HC11: getBuilderMaxFeeBps(0,0)", IFee2(FEE).getBuilderMaxFeeBps(0, 0));
        emit log_named_uint("HC11: getBuilderMaxFeeBps(0,1)", IFee2(FEE).getBuilderMaxFeeBps(0, 1));
        emit log_named_uint("HC11: getBuilderMaxFeeBps(1,1)", IFee2(FEE).getBuilderMaxFeeBps(1, 1));
        // getNextBuilderId + getBuilderInfo via low-level (return type tak pasti - log mentah)
        (bool okNext, bytes memory retNext) = FEE.staticcall(abi.encodeWithSignature("getNextBuilderId()"));
        emit log_string(okNext ? "HC11: getNextBuilderId OK" : "HC11: getNextBuilderId REVERTED");
        if (okNext) emit log_named_bytes("HC11: getNextBuilderId raw", retNext);
        (bool okInfo, bytes memory retInfo) = FEE.staticcall(abi.encodeWithSignature("getBuilderInfo(uint16)", uint16(1)));
        emit log_string(okInfo ? "HC11: getBuilderInfo(1) OK" : "HC11: getBuilderInfo(1) REVERTED");
        if (okInfo) emit log_named_bytes("HC11: getBuilderInfo(1) raw", retInfo);
        // Probe C: approve sebagai caller acak (harus revert - hanya router)
        try IFee2(FEE).approveBuilderFeeByRouter(0, 1, 5000) {
            emit log_string("HC11: approve(5000) as RANDOM caller SUCCEEDS - tidak ada gate router?!");
        } catch (bytes memory r) {
            emit log_string("HC11: approve(5000) as RANDOM caller REVERTS (gate caller ada)");
            emit log_named_bytes("HC11: random-caller revert", r);
        }
        // Probe B (kontrol): approve 300 sebagai ROUTER
        vm.prank(ROUTER);
        try IFee2(FEE).approveBuilderFeeByRouter(0, 1, 300) {
            emit log_string("HC11: approve(300) as ROUTER OK (kontrol)");
        } catch (bytes memory r) {
            emit log_string("HC11: approve(300) as ROUTER REVERTED - approval butuh prasyarat lain, uji cap tidak informatif");
            emit log_named_bytes("HC11: approve-300 revert", r);
            return;
        }
        // Probe A (inti): approve 5000 sebagai ROUTER - di atas cap 300?
        vm.prank(ROUTER);
        try IFee2(FEE).approveBuilderFeeByRouter(0, 1, 5000) {
            emit log_string("HC11: approve(5000) as ROUTER SUCCEEDS - cap TIDAK ditegakkan di approval (lanjut ukur di fill)");
            emit log_named_uint("HC11: getBuilderMaxFeeBps(0,1) after approve-5000", IFee2(FEE).getBuilderMaxFeeBps(0, 1));
            _hc11_fillWithBuilder(1, 5000);
        } catch (bytes memory r) {
            emit log_string("HC11: approve(5000) as ROUTER REVERTS - cap ditegakkan di approval");
            emit log_named_bytes("HC11: approve-5000 revert", r);
            // Probe batas: 301 sebagai ROUTER
            vm.prank(ROUTER);
            try IFee2(FEE).approveBuilderFeeByRouter(0, 1, 301) {
                emit log_string("HC11: approve(301) as ROUTER OK - batas di antara 301..5000, BUKAN 300");
            } catch (bytes memory r2) {
                emit log_string("HC11: approve(301) as ROUTER REVERTS - batas = 300 raw units (GUGUR di lapis approval)");
                emit log_named_bytes("HC11: approve-301 revert", r2);
            }
        }
    }

    // Fill 0.04 BTC dengan builderId tertentu; ukur USDC bersih taker sesudah withdraw-all.
    function _hc11_fillWithBuilder(uint16 builderId, uint16 approvedBps) internal {
        address maker = makeAddr("hc11maker");
        address taker = makeAddr("hc11taker");
        if (!_fundPerps(maker, 5_000e6) || !_fundPerps(taker, 5_000e6)) {
            emit log_string("HC11-FILL: funding gagal - pengukuran fill [U]");
            return;
        }
        uint32 takerUid = IReg2(REG).getUserId(taker);
        emit log_named_uint("HC11-FILL: taker userId", takerUid);
        vm.prank(ROUTER);
        try IFee2(FEE).approveBuilderFeeByRouter(takerUid, builderId, approvedBps) {
            emit log_string("HC11-FILL: approve(takerUid,builder,approvedBps) OK");
        } catch (bytes memory r) {
            emit log_string("HC11-FILL: approve(takerUid,...) REVERTED - fill tetap jalan tanpa fee ter-approve (hasil ukur hati-hati)");
            emit log_named_bytes("HC11-FILL: approve taker revert", r);
        }
        uint256 mark = IOracle2(ORACLE).getPerpsMarkPrice(1);
        uint24 ticks = uint24((mark * 999 / 1000) / 1e17);
        PlaceOrderParams memory buy = PlaceOrderParams({
            marketId: 1, sizeSteps: 40_000, priceTicks: ticks, ttlUnits: 0,
            side: 0, stpMode: 0, orderType: 1, postOnly: true, reduceOnly: false,
            timeInForce: 0, headerVersion: 1, builderId: 0
        });
        (bool okBuy, bytes memory retBuy) = _placeOrderAsRouter(maker, buy);
        emit log_string(okBuy ? "HC11-FILL: maker buy placed" : "HC11-FILL: maker buy FAILED");
        if (!okBuy) emit log_named_bytes("HC11-FILL: maker buy revert", retBuy);
        PlaceOrderParams memory sell = PlaceOrderParams({
            marketId: 1, sizeSteps: 40_000, priceTicks: ticks, ttlUnits: 0,
            side: 1, stpMode: 0, orderType: 0, postOnly: false, reduceOnly: false,
            timeInForce: 3, headerVersion: 1, builderId: builderId
        });
        (bool okSell, bytes memory retSell) = _placeOrderAsRouter(taker, sell);
        emit log_string(okSell ? "HC11-FILL: taker sell placed" : "HC11-FILL: taker sell FAILED");
        if (!okSell) emit log_named_bytes("HC11-FILL: taker sell revert", retSell);
        vm.prank(taker);
        try IOM2(OM).pumpForUser(PERPS, 1, takerUid, 100, 100) {
            emit log_string("HC11-FILL: taker pump OK");
        } catch (bytes memory r) {
            emit log_string("HC11-FILL: taker pump REVERTED");
            emit log_named_bytes("HC11-FILL: pump revert", r);
        }
        uint256 w = ICM2(CM).getWithdrawableUSDC(taker);
        emit log_named_uint("HC11-FILL: taker withdrawable USDC (wad) sesudah fill", w);
        vm.prank(taker);
        try ICM2(CM).withdraw(taker, USDC, w) {
            emit log_string("HC11-FILL: taker withdraw-all OK");
        } catch (bytes memory r) {
            emit log_string("HC11-FILL: taker withdraw REVERTED");
            emit log_named_bytes("HC11-FILL: withdraw revert", r);
        }
        emit log_named_uint("HC11-FILL: taker wallet USDC (6 des) sesudah withdraw-all", IERC20min2(USDC).balanceOf(taker));
        emit log_named_int("HC11-FILL: taker CM tokenBalance sesudah withdraw-all", ICM2(CM).getTokenBalance(taker, USDC));
    }

    // --- H-C-11 rescue probe: router approveBuilderFee(bytes), H-F2-12 ---
    function test_HC11_routerApproveBuilderFee() public {
        address userA = makeAddr("hc11probe");
        if (!_fundPerps(userA, 1_000_000e6)) {
            emit log_string("HC11-P: funding gagal - uji [U]");
            return;
        }
        emit log_named_address("HC11-P: userA", userA);
        bytes memory p1 = abi.encode(uint32(1), uint16(1), uint16(5000));
        bytes memory p2 = abi.encode(uint32(0), uint16(1), uint16(5000));
        bytes memory p3 = abi.encode(uint16(1), uint16(5000));
        vm.startPrank(userA);
        (bool ok1, bytes memory r1) = ROUTER.call(abi.encodeWithSelector(0x8fb67e6c, p1));
        emit log_named_string("HC11-P: as userA (1,1,5000)", ok1 ? "OK" : "REVERT");
        if (!ok1) emit log_named_bytes("HC11-P: revertdata", r1);
        (bool ok2, bytes memory r2) = ROUTER.call(abi.encodeWithSelector(0x8fb67e6c, p2));
        emit log_named_string("HC11-P: as userA (0,1,5000)", ok2 ? "OK" : "REVERT");
        if (!ok2) emit log_named_bytes("HC11-P: revertdata", r2);
        (bool ok3, bytes memory r3) = ROUTER.call(abi.encodeWithSelector(0x8fb67e6c, p3));
        emit log_named_string("HC11-P: as userA (1,5000) short", ok3 ? "OK" : "REVERT");
        if (!ok3) emit log_named_bytes("HC11-P: revertdata", r3);
        vm.stopPrank();
        vm.startPrank(ROUTER);
        (bool ok4, bytes memory r4) = ROUTER.call(abi.encodeWithSelector(0x8fb67e6c, p1));
        emit log_named_string("HC11-P: as ROUTER (1,1,5000)", ok4 ? "OK" : "REVERT");
        if (!ok4) emit log_named_bytes("HC11-P: revertdata", r4);
        vm.stopPrank();
        emit log_named_uint("HC11-P: getBuilderMaxFeeBps(1,1) after", IFee2(FEE).getBuilderMaxFeeBps(1, 1));
        emit log_string("HC11-P: probe selesai - lihat OK/REVERT di atas");
    }


    // ---------- H-C-09 helpers ----------
    function _hc09_readConfig(uint16 mkt)
        internal
        returns (Cfg memory cfg)
    {
        (bool okCfg, bytes memory rawCfg) = PERPS.staticcall(abi.encodeWithSignature("getMarketConfig(uint16)", mkt));
        if (!okCfg) {
            emit log_string("HC09: getMarketConfig REVERTED - uji [U]");
            return cfg;
        }
        emit log_named_uint("HC09: getMarketConfig raw length", rawCfg.length);
        cfg.minStep = uint32(_word(rawCfg, 192));
        cfg.maxStep = uint32(_word(rawCfg, 224));
        cfg.oiLimit = uint32(_word(rawCfg, 256));
        cfg.stepSize = uint64(_word(rawCfg, 288));
        cfg.stepPrice = uint64(_word(rawCfg, 320));
        emit log_named_uint("HC09: minOrderStep", cfg.minStep);
        emit log_named_uint("HC09: maxOrderStep", cfg.maxStep);
        emit log_named_uint("HC09: oiLimitSteps", cfg.oiLimit);
        emit log_named_uint("HC09: stepSize (wad/step)", cfg.stepSize);
        emit log_named_uint("HC09: stepPrice (wad/tick)", cfg.stepPrice);
        if (rawCfg.length >= 384) emit log_named_uint("HC09: field-11 raw (word 11)", _word(rawCfg, 352));
        emit log_named_uint("HC09: outer offset word0", _word(rawCfg, 0));
        try IPerpsCfg(PERPS).getMarketConfig(mkt) returns (MarketConfig10 memory c) {
            emit log_named_uint("HC09: struct-decode oiLimitSteps", c.oiLimitSteps);
            emit log_named_uint("HC09: struct-decode stepSize", c.stepSize);
            emit log_named_uint("HC09: struct-decode stepPrice", c.stepPrice);
            emit log_named_uint("HC09: struct-decode maxLeverage", c.maxLeverage);
        } catch (bytes memory r) {
            emit log_string("HC09: struct-decode getMarketConfig REVERTED (pakai raw words di atas)");
            emit log_named_bytes("HC09: struct-decode revert", r);
        }
    }

    function _hc09_placeSide(address account, uint16 mkt, uint24 ticks, uint256 totalSteps, Cfg memory cfg, uint8 side)
        internal
        returns (uint256 placed)
    {
        uint256 remaining = totalSteps;
        for (uint256 i = 0; i < 12 && remaining > 0; i++) {
            uint32 sz = remaining > cfg.maxStep ? cfg.maxStep : uint32(remaining);
            if (sz < cfg.minStep) break;
            bool isBuy = side == 0;
            PlaceOrderParams memory p = PlaceOrderParams({
                marketId: mkt, sizeSteps: sz, priceTicks: ticks, ttlUnits: 0,
                side: side, stpMode: 0, orderType: isBuy ? 1 : 0, postOnly: isBuy, reduceOnly: false,
                timeInForce: isBuy ? 0 : 3, headerVersion: 1, builderId: 0
            });
            (bool ok, bytes memory ret) = _placeOrderAsRouter(account, p);
            emit log_string(ok ? "HC09: side order placed" : "HC09: side order FAILED");
            if (!ok) { emit log_named_bytes("HC09: side order revert", ret); break; }
            placed += sz;
            remaining -= sz;
        }
    }

    // ---------- H-C-09 Part A: apakah upper bergerak sesudah resting buy? ----------
    function test_HC09_upperBoundMoves() public {
        uint16 mkt = 15; // AERO
        Cfg memory cfg = _hc09_readConfig(mkt);
        if (cfg.stepSize == 0 || cfg.stepPrice == 0) {
            emit log_string("HC09-A: config mengandung 0 - uji [U]");
            return;
        }
        uint256 oiBefore = IPerps2(PERPS).getOpenInterest(mkt);
        uint256 upperBefore = IPerps2(PERPS).getOpenInterestUpperBound(mkt);
        emit log_named_uint("HC09-A: OI m15 before", oiBefore);
        emit log_named_uint("HC09-A: upper m15 before", upperBefore);
        address maker = makeAddr("hc09amaker");
        if (!_fundPerps(maker, 1_000_000e6)) {
            emit log_string("HC09-A: funding gagal - uji [U]");
            return;
        }
        uint256 mark = IOracle2(ORACLE).getPerpsMarkPrice(mkt);
        emit log_named_uint("HC09-A: mark m15 (wad)", mark);
        uint24 ticks = uint24((mark * 999 / 1000) / cfg.stepPrice);
        emit log_named_uint("HC09-A: buy ticks", ticks);
        if (ticks == 0) {
            emit log_string("HC09-A: ticks = 0 (stepPrice >= mark) - uji [U]");
            return;
        }
        uint32 probeSize = cfg.maxStep < 100_000 ? cfg.maxStep : 100_000;
        if (probeSize < cfg.minStep) probeSize = cfg.minStep;
        PlaceOrderParams memory buy = PlaceOrderParams({
            marketId: mkt, sizeSteps: probeSize, priceTicks: ticks, ttlUnits: 0,
            side: 0, stpMode: 0, orderType: 1, postOnly: true, reduceOnly: false,
            timeInForce: 0, headerVersion: 1, builderId: 0
        });
        (bool okBuy, bytes memory retBuy) = _placeOrderAsRouter(maker, buy);
        emit log_string(okBuy ? "HC09-A: resting maker buy placed" : "HC09-A: resting maker buy FAILED");
        if (!okBuy) emit log_named_bytes("HC09-A: maker buy revert", retBuy);
        uint256 upperAfter = IPerps2(PERPS).getOpenInterestUpperBound(mkt);
        emit log_named_uint("HC09-A: OI m15 after resting buy", IPerps2(PERPS).getOpenInterest(mkt));
        emit log_named_uint("HC09-A: upper m15 after resting buy", upperAfter);
        if (upperAfter > upperBefore) {
            emit log_string("HC09-A: upper NAIK sesudah resting buy - upper = projected OI (OI + order resting), BUKAN cap statis");
            emit log_named_uint("HC09-A: upper delta", upperAfter - upperBefore);
            emit log_named_uint("HC09-A: resting buy notional base (wad)", uint256(probeSize) * uint256(cfg.stepSize));
        } else {
            emit log_string("HC09-A: upper TIDAK bergerak sesudah resting buy - upper bukan projected OI (atau buy tidak tercatat)");
        }
    }

    // ---------- H-C-09 Part B: isi-sampai-batas (fill headroom + 10%) ----------
    function test_HC09_fillToBound() public {
        uint16 mkt = 15; // AERO
        Cfg memory cfg = _hc09_readConfig(mkt);
        if (cfg.stepSize == 0 || cfg.stepPrice == 0 || cfg.oiLimit == 0) {
            emit log_string("HC09-B: config mengandung 0 - uji [U]");
            return;
        }
        address maker = makeAddr("hc09bmaker");
        address taker = makeAddr("hc09btaker");
        if (!_fundPerps(maker, 1_000_000e6) || !_fundPerps(taker, 1_000_000e6)) {
            emit log_string("HC09-B: funding gagal - uji [U]");
            return;
        }
        uint256 mark = IOracle2(ORACLE).getPerpsMarkPrice(mkt);
        uint24 ticks = uint24((mark * 999 / 1000) / cfg.stepPrice);
        emit log_named_uint("HC09-B: mark m15 (wad)", mark);
        emit log_named_uint("HC09-B: buy ticks", ticks);
        if (ticks == 0) {
            emit log_string("HC09-B: ticks = 0 - uji [U]");
            return;
        }
        uint256 target;
        bool clamped;
        {
            uint256 oiStepsNow = IPerps2(PERPS).getOpenInterest(mkt) / cfg.stepSize;
            emit log_named_uint("HC09-B: OI m15 in steps now", oiStepsNow);
            if (oiStepsNow >= cfg.oiLimit) {
                emit log_string("HC09-B: OI sudah di/atas cap SEBELUM fill - pasar sudah penuh (uji tidak informatif)");
                return;
            }
            uint256 headroom = uint256(cfg.oiLimit) - oiStepsNow;
            target = headroom + headroom / 10;
            emit log_named_uint("HC09-B: headroom steps", headroom);
            emit log_named_uint("HC09-B: target fill steps (+10%)", target);
            uint256 notionalWad = target * uint256(cfg.stepSize) * mark / 1e18;
            emit log_named_uint("HC09-B: target notional (wad USD)", notionalWad);
            if (notionalWad > 3_000_000e18) {
                target = 3_000_000e18 * 1e18 / (uint256(cfg.stepSize) * mark);
                clamped = true;
                emit log_named_uint("HC09-B: target di-clamp margin ke steps", target);
            }
        }
        uint256 placedMaker = _hc09_placeSide(maker, mkt, ticks, target, cfg, 0);
        emit log_named_uint("HC09-B: total maker steps placed", placedMaker);
        uint256 placedTaker = _hc09_placeSide(taker, mkt, ticks, placedMaker, cfg, 1);
        emit log_named_uint("HC09-B: total taker steps placed", placedTaker);
        uint256 oiAfter = IPerps2(PERPS).getOpenInterest(mkt);
        uint256 upperAfter = IPerps2(PERPS).getOpenInterestUpperBound(mkt);
        emit log_named_uint("HC09-B: OI m15 after fill attempt", oiAfter);
        emit log_named_uint("HC09-B: upper m15 after fill attempt", upperAfter);
        emit log_named_uint("HC09-B: cap in base wad (oiLimit*stepSize)", uint256(cfg.oiLimit) * uint256(cfg.stepSize));
        if (oiAfter > uint256(cfg.oiLimit) * uint256(cfg.stepSize)) {
            emit log_string("HC09-B: OI MELEBIHI cap sesudah fill - batas Max OI TIDAK ditegakkan di jalur fill (CONFIRM-kandidat, ukur dampak)");
        } else if (placedTaker == 0) {
            emit log_string("HC09-B: taker gagal place - fill tidak terjadi, hasil [U] (lihat revert di atas)");
        } else {
            emit log_string(clamped ? "HC09-B: fill ter-clamp margin - TIDAK mencapai cap, hasil [U]-parsial (butuh multi-order/funding lebih besar = fase-2)" : "HC09-B: OI naik tapi tetap di bawah cap - batas belum tersentuh, hasil [U]-parsial");
        }
    }
}
