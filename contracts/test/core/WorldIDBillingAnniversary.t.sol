// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {BillingFixture} from "./WorldIDBilling.t.sol";
import {IWorldIDBilling} from "../../src/core/interfaces/IWorldIDBilling.sol";
import {DateTimeLib} from "solady/utils/DateTimeLib.sol";

contract WorldIDBillingAnniversaryTest is BillingFixture {
    function test_ManagerOnlyAndValidAnniversary() public {
        vm.expectRevert(IWorldIDBilling.AnniversaryNotSet.selector);
        billing.quoteCapacity(_scope(OCT_2026), 1, NOV_2026);
        vm.expectRevert(IWorldIDBilling.NotRpManager.selector);
        billing.setAnniversaryDay(RP_ID, 10, 0);
        vm.startPrank(manager);
        vm.expectRevert(IWorldIDBilling.InvalidAnniversary.selector);
        billing.setAnniversaryDay(RP_ID, 0, 0);
        vm.expectRevert(IWorldIDBilling.InvalidAnniversary.selector);
        billing.setAnniversaryDay(RP_ID, 32, 0);
        vm.expectRevert(IWorldIDBilling.InvalidAnniversary.selector);
        billing.setAnniversaryDay(RP_ID, 31, 86400);
        vm.stopPrank();
        _set(1, 12 hours);
        _manager(user);
        vm.expectRevert(IWorldIDBilling.NotRpManager.selector);
        _set(2, 0);
    }

    function test_UnitPriceBeforeSetup() public {
        assertEq(billing.unitPrice(), PRICE_PER_WORLD_ID / 2);
        vm.expectRevert(IWorldIDBilling.AnniversaryNotSet.selector);
        billing.registerMany(_scope(OCT_2026), new IWorldIDBilling.Registration[](0));
        vm.warp(NOW + MAX_PRICE_AGE + 1);
        vm.expectRevert(abi.encodeWithSelector(IWorldIDBilling.StalePrice.selector, NOW));
        billing.unitPrice();
    }

    function test_PreviewAfterSkippedPeriodsMatchesManagerWrite() public {
        _set(10, 14 hours);
        _set(31, 16 hours);
        vm.warp(_date(2027, 3, 1, 16 hours));
        (IWorldIDBilling.Schedule memory preview, bool initial) = billing.previewAnniversaryDay(RP_ID, 1, 0);
        assertFalse(initial);
        assertEq(preview.current.start, _date(2027, 3, 1, 16 hours));
        assertEq(preview.current.end, _date(2027, 3, 31, 16 hours));
        assertEq(preview.next.end, _date(2027, 4, 1, 0));
        assertEq(billing.getBillingPeriods(RP_ID).pending.day, 0);
        vm.expectEmit(address(billing));
        emit IWorldIDBilling.AnniversarySet(RP_ID, 1, 0, preview.current.end);
        _set(1, 0);
        assertEq(abi.encode(billing.getBillingPeriods(RP_ID)), abi.encode(preview));
    }

    function test_BatchAtYearBoundaryUsesOnlyNewPeriod() public {
        uint64 boundary = _date(2027, 1, 1, 1);
        vm.warp(boundary - 1);
        _set(1, 1);
        priceSource.set(USD_PER_WLD, vm.getBlockTimestamp());
        _buy(boundary, 1);
        IWorldIDBilling.BillingContext memory scope = _scope(boundary);
        IWorldIDBilling.Registration[] memory entries = new IWorldIDBilling.Registration[](1);
        entries[0] = IWorldIDBilling.Registration(_authorize(scope), boundary, NULLIFIER, _proof());
        vm.expectRevert(IWorldIDBilling.PeriodNotCurrent.selector);
        billing.registerMany(scope, entries);

        vm.warp(boundary);
        vm.expectRevert(IWorldIDBilling.PeriodNotCurrent.selector);
        billing.registerMany(_scope(_date(2026, 12, 1, 1)), entries);
        vm.expectEmit(address(billing));
        emit IWorldIDBilling.RegisteredForPeriod(RP_ID, boundary, NULLIFIER, _date(2027, 2, 1, 1));
        assertTrue(billing.registerMany(scope, entries)[0]);
    }

    function test_PrepaymentAndReplacement() public {
        vm.warp(_date(2026, 12, 9, 0));
        priceSource.set(USD_PER_WLD, block.timestamp);
        _set(10, 14 hours);
        IWorldIDBilling.Schedule memory initial = billing.getBillingPeriods(RP_ID);
        assertEq(initial.current.start, _date(2026, 11, 10, 14 hours));
        assertEq(initial.next.end, _date(2027, 1, 10, 14 hours));
        uint256 cost = billing.quoteCapacity(_scope(initial.next.start), 2, initial.next.end);
        assertEq(cost, 2 * PRICE_PER_WORLD_ID / 2);
        vm.prank(rp);
        billing.buyCapacity(_scope(initial.next.start), 2, initial.next.end, cost);
        _set(5, 14 hours);
        assertEq(billing.getBillingPeriods(RP_ID).next.end, _date(2027, 1, 5, 14 hours));
        _set(20, 14 hours);
        IWorldIDBilling.Schedule memory scheduled = billing.getBillingPeriods(RP_ID);
        assertEq(scheduled.current.end, initial.current.end);
        assertEq(scheduled.pending.day, 20);
        assertEq(scheduled.next.end, _date(2026, 12, 20, 14 hours));
        vm.expectRevert(IWorldIDBilling.PeriodChanged.selector);
        vm.prank(rp);
        billing.buyCapacity(_scope(initial.next.start), 2, initial.next.end, cost);
        assertEq(wld.balanceOf(feeRecipient), cost);
        vm.warp(initial.current.end - 1);
        assertEq(billing.getBillingPeriods(RP_ID).current.start, initial.current.start);
        vm.warp(initial.current.end);
        IWorldIDBilling.Schedule memory bridge = billing.getBillingPeriods(RP_ID);
        assertEq(bridge.pending.day, 0);
        assertEq(bridge.current.start, initial.next.start);
        assertEq(bridge.current.end, scheduled.next.end);
        (uint256 paid,) = billing.getPeriodCapacity(RP_ID, bridge.current.start);
        assertEq(paid, 2);
        _set(15, 0);
        assertEq(billing.getBillingPeriods(RP_ID).current.start, bridge.current.start);
        assertEq(billing.getBillingPeriods(RP_ID).next.end, _date(2027, 1, 15, 0));
        vm.warp(_date(2032, 2, 27, 0));
        assertEq(billing.getBillingPeriods(RP_ID).current.start, _date(2032, 2, 15, 0));
    }

    function test_RegistrationAndFullPrice() public {
        _set(1, 12 hours);
        _set(1, 12 hours + 1);
        assertEq(billing.getBillingPeriods(RP_ID).next.end, NOV_2026 + 1);
        assertEq(billing.quoteCapacity(_scope(NOV_2026), 1, NOV_2026 + 1), PRICE_PER_WORLD_ID / 2);
        vm.prank(rp);
        billing.buyCapacity(_scope(OCT_2026), 1, NOV_2026, PRICE_PER_WORLD_ID / 2);
        IWorldIDBilling.RegistrationAuthorization memory auth = _authorize(_scope(OCT_2026));
        vm.expectRevert(IWorldIDBilling.PeriodNotCurrent.selector);
        billing.register(_scope(NOV_2026), auth, NOW, NULLIFIER, _proof());
        vm.expectEmit(true, true, true, true, address(billing));
        emit IWorldIDBilling.RegisteredForPeriod(RP_ID, OCT_2026, NULLIFIER, NOV_2026);
        assertTrue(_register(auth, NULLIFIER));
        vm.warp(NOV_2026);
        vm.expectRevert(IWorldIDBilling.PeriodNotCurrent.selector);
        billing.registerMany(_scope(OCT_2026), new IWorldIDBilling.Registration[](0));
        vm.warp(NOV_2026 + 1);
        assertEq(billing.getBillingPeriods(RP_ID).current.start, NOV_2026 + 1);
    }

    function test_MissingDayAndCoincidentTransition() public {
        vm.warp(_date(2027, 2, 18, 0));
        _set(1, 10 hours);
        _set(31, 10 hours);
        assertEq(billing.getBillingPeriods(RP_ID).next.end, _date(2027, 3, 31, 10 hours));
        vm.warp(_date(2027, 3, 1, 10 hours));
        assertEq(billing.getBillingPeriods(RP_ID).next.end, _date(2027, 5, 1, 10 hours));
        vm.warp(_date(2028, 3, 1, 10 hours) - 1);
        assertEq(billing.getBillingPeriods(RP_ID).current.start, _date(2028, 1, 31, 10 hours));
    }

    function test_FirstSetupAndSameAnniversary() public {
        uint64 at = _date(2026, 10, 18, 0);
        vm.warp(at);
        priceSource.set(USD_PER_WLD, at);
        _set(10, 0);
        IWorldIDBilling.Schedule memory schedule = billing.getBillingPeriods(RP_ID);
        assertEq(schedule.current.start, _date(2026, 10, 10, 0));
        assertEq(schedule.current.end, _date(2026, 11, 10, 0));
        vm.prank(rp);
        billing.buyCapacity(_scope(schedule.current.start), 1, schedule.current.end, PRICE_PER_WORLD_ID / 2);
        _set(10, 0);
        assertEq(billing.getBillingPeriods(RP_ID).next.end, _date(2026, 12, 10, 0));
    }

    function test_CancellingPendingChangeRestoresPrepaidPeriod() public {
        _set(10, 14 hours);
        IWorldIDBilling.Schedule memory original = billing.getBillingPeriods(RP_ID);
        _buy(original.next.start, 2);
        _set(20, 16 hours);
        uint64 shortEnd = billing.getBillingPeriods(RP_ID).next.end;
        assertLt(shortEnd, original.next.end);

        (IWorldIDBilling.Schedule memory preview, bool initial) = billing.previewAnniversaryDay(RP_ID, 10, 14 hours);
        assertFalse(initial);
        assertEq(abi.encode(preview), abi.encode(original));
        _set(10, 14 hours);
        assertEq(abi.encode(billing.getBillingPeriods(RP_ID)), abi.encode(original));
        vm.expectRevert(IWorldIDBilling.PeriodChanged.selector);
        billing.quoteCapacity(_scope(original.next.start), 1, shortEnd);

        vm.warp(original.next.start);
        assertEq(billing.getBillingPeriods(RP_ID).current.end, original.next.end);
        (uint256 capacity,) = billing.getPeriodCapacity(RP_ID, original.next.start);
        assertEq(capacity, 2);
    }

    function test_SkipUnpaidBridgeAndPrepayFollowingPeriod() public {
        _set(10, 52223);
        _set(20, 52223);
        vm.warp(billing.getBillingPeriods(RP_ID).current.end);
        IWorldIDBilling.Schedule memory bridge = billing.getBillingPeriods(RP_ID);
        priceSource.set(USD_PER_WLD, block.timestamp);
        vm.prank(rp);
        billing.buyCapacity(_scope(bridge.next.start), 1, bridge.next.end, PRICE_PER_WORLD_ID / 2);
        vm.warp(bridge.next.start);
        IWorldIDBilling.Schedule memory renewal = billing.getBillingPeriods(RP_ID);
        assertEq(renewal.current.start, bridge.current.end);
        (uint256 capacity,) = billing.getPeriodCapacity(RP_ID, renewal.current.start);
        assertEq(capacity, 1);
    }

    function testFuzz_PrepaidStartAndPriceSurviveRescheduling(uint64 at, uint8 day, uint32 time, uint32 seats) public {
        vm.warp(bound(at, NOW, 4102444800));
        priceSource.set(USD_PER_WLD, block.timestamp);
        _set(31, 52223);
        IWorldIDBilling.Schedule memory beforeChange = billing.getBillingPeriods(RP_ID);
        uint256 amount = bound(seats, 1, 1000);
        uint256 price = amount * PRICE_PER_WORLD_ID / 2;
        IWorldIDBilling.BillingContext memory scope = _scope(beforeChange.next.start);
        vm.prank(rp);
        billing.buyCapacity(scope, amount, beforeChange.next.end, price);

        _set(uint8(bound(day, 1, 31)), uint32(bound(time, 0, 86399)));
        IWorldIDBilling.Schedule memory afterChange = billing.getBillingPeriods(RP_ID);
        assertEq(afterChange.current.start, beforeChange.current.start);
        assertEq(afterChange.current.end, beforeChange.current.end);
        assertEq(afterChange.next.start, scope.periodStart);
        assertGt(afterChange.next.end, afterChange.next.start);
        assertLe(afterChange.next.end - afterChange.next.start, 31 days);
        assertEq(billing.quoteCapacity(scope, amount, afterChange.next.end), price);
        assertEq(wld.balanceOf(feeRecipient), price);

        vm.warp(afterChange.current.end);
        IWorldIDBilling.Schedule memory renewed = billing.getBillingPeriods(RP_ID);
        assertEq(renewed.current.start, scope.periodStart);
        assertEq(renewed.current.end, afterChange.next.end);
        assertEq(renewed.next.start, renewed.current.end);
        (uint256 capacity,) = billing.getPeriodCapacity(RP_ID, renewed.current.start);
        assertEq(capacity, amount);
    }

    function _date(uint256 y, uint256 m, uint256 d, uint256 time) internal pure returns (uint64) {
        return uint64(DateTimeLib.dateToTimestamp(y, m, d) + time);
    }
}
