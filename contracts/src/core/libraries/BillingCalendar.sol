// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {DateTimeLib} from "solady/utils/DateTimeLib.sol";
import {SafeCast} from "@openzeppelin/contracts/utils/math/SafeCast.sol";
import {IWorldIDBilling as Billing} from "../interfaces/IWorldIDBilling.sol";

library BillingCalendar {
    function preview(Billing.Schedule memory stored, uint8 day, uint32 secondsUTC, uint256 timestamp)
        internal
        pure
        returns (Billing.Schedule memory schedule, bool initial)
    {
        if (day == 0 || day > 31 || secondsUTC >= 1 days) revert Billing.InvalidAnniversary();
        Billing.Anniversary memory requested = Billing.Anniversary(day, secondsUTC);
        schedule = resolve(stored, timestamp);
        initial = schedule.active.day == 0;
        if (initial) {
            schedule.active = requested;
            schedule.current = containing(requested, timestamp);
        } else if (day == schedule.active.day && secondsUTC == schedule.active.secondsUTC) {
            delete schedule.pending;
        } else {
            schedule.pending = requested;
        }
        schedule.next = _following(requested, schedule.current.end);
    }

    function resolve(Billing.Schedule memory schedule, uint256 timestamp)
        internal
        pure
        returns (Billing.Schedule memory)
    {
        if (schedule.active.day == 0 || timestamp < schedule.current.end) return schedule;
        if (schedule.pending.day != 0) {
            schedule.active = schedule.pending;
            delete schedule.pending;
        }
        schedule.current = timestamp < schedule.next.end ? schedule.next : containing(schedule.active, timestamp);
        schedule.next = _following(schedule.active, schedule.current.end);
        return schedule;
    }

    function _following(Billing.Anniversary memory anniversary, uint64 start)
        internal
        pure
        returns (Billing.Period memory)
    {
        // If start is itself an occurrence, containing() returns the full following period.
        return Billing.Period(start, containing(anniversary, start).end);
    }

    /// @dev Shifting the clock makes a missing date land at midnight on the first day
    /// of the next month. Thus the previous nominal month's occurrence is never in the future.
    function containing(Billing.Anniversary memory anniversary, uint256 timestamp)
        internal
        pure
        returns (Billing.Period memory)
    {
        (uint64 boundary, uint256 first) = _occurrence(anniversary, timestamp - anniversary.secondsUTC);
        if (timestamp < boundary) {
            (uint64 previous,) = _occurrence(anniversary, first - 1);
            return Billing.Period(previous, boundary);
        }
        // Exactly 31 days after the first always falls in the next month.
        (uint64 following,) = _occurrence(anniversary, first + 31 days);
        return Billing.Period(boundary, following);
    }

    /// @dev Resolve the anniversary for the month containing the shifted timestamp.
    function _occurrence(Billing.Anniversary memory anniversary, uint256 shifted)
        private
        pure
        returns (uint64 boundary, uint256 first)
    {
        (uint256 year, uint256 month,) = DateTimeLib.timestampToDate(shifted);
        first = DateTimeLib.dateToTimestamp(year, month, 1);
        uint256 daysInMonth = DateTimeLib.daysInMonth(year, month);
        uint256 offset = anniversary.day > daysInMonth ? daysInMonth : anniversary.day - 1;
        boundary = SafeCast.toUint64(first + offset * 1 days + anniversary.secondsUTC);
    }
}
