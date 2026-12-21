// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Test} from "forge-std/Test.sol";
import {IWorldIDBilling} from "../../src/core/interfaces/IWorldIDBilling.sol";
import {BillingCalendar} from "../../src/core/libraries/BillingCalendar.sol";
import {DateTimeLib} from "solady/utils/DateTimeLib.sol";

contract BillingCalendarTest is Test {
    function test_ReplacePendingAnniversaryAndSkipPeriods() public pure {
        IWorldIDBilling.Schedule memory schedule;
        uint64 at = _date(2026, 12, 9, 0);
        bool initial;
        (schedule, initial) = BillingCalendar.preview(schedule, 10, 14 hours, at);
        assertTrue(initial);
        (schedule,) = BillingCalendar.preview(schedule, 5, 14 hours, at);
        (schedule, initial) = BillingCalendar.preview(schedule, 20, 14 hours, at);
        assertFalse(initial);
        assertEq(schedule.current.start, _date(2026, 11, 10, 14 hours));
        assertEq(schedule.current.end, _date(2026, 12, 10, 14 hours));
        assertEq(schedule.next.start, schedule.current.end);
        assertEq(schedule.next.end, _date(2026, 12, 20, 14 hours));

        schedule = BillingCalendar.resolve(schedule, schedule.current.end);
        assertEq(schedule.active.day, 20);
        assertEq(schedule.pending.day, 0);
        assertEq(schedule.current.start, _date(2026, 12, 10, 14 hours));
        assertEq(schedule.current.end, _date(2026, 12, 20, 14 hours));
        schedule = BillingCalendar.resolve(schedule, _date(2032, 1, 1, 0));
        assertEq(schedule.current.start, _date(2031, 12, 20, 14 hours));
        assertEq(schedule.current.end, _date(2032, 1, 20, 14 hours));
    }

    function test_ReapplyingActiveAnniversaryCancelsPendingChange() public pure {
        IWorldIDBilling.Schedule memory schedule;
        uint64 at = _date(2026, 12, 9, 0);
        (schedule,) = BillingCalendar.preview(schedule, 10, 14 hours, at);
        bytes memory original = abi.encode(schedule);

        (schedule,) = BillingCalendar.preview(schedule, 20, 16 hours, at);
        assertEq(schedule.next.end, _date(2026, 12, 20, 16 hours));

        bool initial;
        (schedule, initial) = BillingCalendar.preview(schedule, 10, 14 hours, at);
        assertFalse(initial);
        assertEq(schedule.pending.day, 0);
        assertEq(schedule.pending.secondsUTC, 0);
        assertEq(abi.encode(schedule), original);

        (schedule,) = BillingCalendar.preview(schedule, 10, 14 hours, at);
        assertEq(abi.encode(schedule), original);
    }

    function test_ChangingOnlyTheTimeSchedulesANewAnniversary() public pure {
        IWorldIDBilling.Schedule memory schedule;
        uint64 at = _date(2026, 12, 9, 0);
        (schedule,) = BillingCalendar.preview(schedule, 10, 14 hours, at);
        (schedule,) = BillingCalendar.preview(schedule, 10, 16 hours, at);
        assertEq(schedule.pending.day, 10);
        assertEq(schedule.pending.secondsUTC, 16 hours);
        assertEq(schedule.current.end, _date(2026, 12, 10, 14 hours));
        assertEq(schedule.next.end, _date(2026, 12, 10, 16 hours));

        schedule = BillingCalendar.resolve(schedule, schedule.current.end);
        assertEq(schedule.active.secondsUTC, 16 hours);
        assertEq(schedule.pending.day, 0);
    }

    function test_MissingDayCoincidesWithCurrentEnd() public pure {
        IWorldIDBilling.Schedule memory schedule;
        uint64 at = _date(2027, 2, 24, 0);
        (schedule,) = BillingCalendar.preview(schedule, 1, 52223, at);
        (schedule,) = BillingCalendar.preview(schedule, 31, 52223, at);
        assertEq(schedule.current.end, _date(2027, 3, 1, 52223));
        assertEq(schedule.next.start, schedule.current.end);
        assertEq(schedule.next.end, _date(2027, 3, 31, 52223));
    }

    function test_LeapDayAndLastSecond() public pure {
        for (uint8 day = 29; day <= 31; ++day) {
            IWorldIDBilling.Anniversary memory a = IWorldIDBilling.Anniversary(day, 86399);
            uint64 leap = _date(2028, 2, 29, 86399);
            uint64 occurrence = day == 29 ? leap : leap + 1 days;
            assertEq(BillingCalendar.containing(a, leap - 1).end, occurrence);
            assertEq(BillingCalendar.containing(a, occurrence).end, _date(2028, 3, day, 86399));
            assertEq(BillingCalendar.containing(a, _date(2027, 2, 18, 0)).end, _date(2027, 3, 1, 86399));
        }
    }

    function testFuzz_Contiguous(uint64 at, uint8 day, uint32 secondsUTC) public pure {
        at = uint64(bound(at, 946684800, 4102444800));
        IWorldIDBilling.Anniversary memory a =
            IWorldIDBilling.Anniversary(uint8(bound(day, 1, 31)), uint32(bound(secondsUTC, 0, 86399)));
        IWorldIDBilling.Period memory p = BillingCalendar.containing(a, at);
        assertLe(p.start, at);
        assertGt(p.end, at);
        assertLe(p.end - p.start, 31 days);
        assertEq(BillingCalendar.containing(a, p.end).start, p.end);
        assertEq(BillingCalendar.containing(a, p.start - 1).end, p.start);
    }

    function _date(uint256 y, uint256 m, uint256 d, uint256 time) internal pure returns (uint64) {
        return uint64(DateTimeLib.dateToTimestamp(y, m, d) + time);
    }
}
