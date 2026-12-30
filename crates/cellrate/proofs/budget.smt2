; SPDX-License-Identifier: GPL-3.0-only
; GCRA refinement of a signed-credit token bucket, in integer nanoseconds.
; An independent variable for each product keeps the proof linear. We prove
; the step for every nonnegative allowance and extra cost, including values
; larger than Duration::MAX. Rust checks the products before using them.
(set-logic QF_LIA)
(define-fun limit () Int (- (* 18446744073709551616 1000000000) 1))
(define-fun valid ((n Int)) Bool (and (<= 0 n) (<= n limit)))
(define-fun min2 ((a Int) (b Int)) Int (ite (< a b) a b))
(define-fun max2 ((a Int) (b Int)) Int (ite (> a b) a b))
(define-fun sub ((a Int) (b Int)) Int (max2 0 (- a b)))

(declare-const interval Int)
(declare-const tolerance Int) ; interval * (burst - 1)
(declare-const extra Int)     ; interval * (cost - 1)
(declare-const debt Int)
(declare-const credit Int)
(declare-const last Int)
(declare-const now Int)
(define-fun capacity () Int (+ tolerance interval))
(define-fun price () Int (+ extra interval))

; Initially debt is zero and credit is capacity. A lower quota can make
; credit negative. This is the only relation assumed between the two states.
(assert (and (valid last) (valid now) (valid debt) (valid capacity)
             (>= interval 0) (>= tolerance 0) (>= extra 0)
             (= (+ credit debt) capacity)))
(define-fun available ((t Int)) Int (min2 capacity (+ credit (sub t last))))
(define-fun pending () Int (sub debt (sub now last)))
(define-fun room () Int (- tolerance extra))
(define-fun admit () Bool (and (>= room 0) (<= pending room)))
(define-fun charged () Int (+ pending extra interval))
(define-fun admission-correct () Bool
  (and (= (+ pending (available now)) capacity)
       (= admit (>= (available now) price))
       (= (> extra tolerance) (> price capacity))
       (=> (= extra 0) (= admit (<= pending tolerance)))
       (=> admit (and (valid charged) (<= charged capacity)
                      (= (+ charged (- (available now) price)) capacity)))))

; Exact earliest retry, including timestamps before the last accepted event.
; If retry exceeds limit, no representable later timestamp can work.
(declare-const later Int)
(assert (and (valid later) (>= later now)))
(define-fun retry () Int (+ (max2 now last) (sub pending room)))
(define-fun retry-correct () Bool
  (=> (not admit)
      (and (> retry now)
           (= (>= (available later) price)
              (and (>= room 0) (<= retry later))))))

; ITU-T I.371, Annex A.1. For one unit on a monotonic clock, the decision,
; next theoretical arrival time (TAT) and retry match virtual scheduling.
; The absolute TAT may exceed the clock range. Rust stores only debt.
(define-fun tat () Int (+ last debt))
(define-fun scheduling-correct () Bool
  (=> (and (>= now last) (= extra 0))
      (and (= admit (>= now (- tat tolerance)))
           (=> admit (= (+ now charged) (+ (max2 now tat) interval)))
           (=> (not admit) (= retry (- tat tolerance))))))

; Saturating an oversized refund before subtracting is exact.
(declare-const refund Int)
(assert (>= refund 0))
(define-fun refunded () Int (sub pending (min2 refund limit)))
(define-fun refund-correct () Bool
  (and (valid refunded)
       (= (+ refunded (min2 capacity (+ (available now) refund))) capacity)))

; Switching quotas preserves outstanding time. Zero capacity disables pacing.
(declare-const new-capacity Int)
(assert (valid new-capacity))
(define-fun new-debt () Int (ite (= new-capacity 0) 0 pending))
(define-fun new-credit () Int
  (ite (= new-capacity 0) 0 (+ (available now) (- new-capacity capacity))))
(define-fun change-correct () Bool
  (and (valid new-debt) (= (+ new-credit new-debt) new-capacity)))

; Folding the maximum finite delay over a group starts at zero.
(declare-const previous Int)
(declare-const wait Int)
(assert (and (>= previous 0) (>= wait 0)))
(define-fun group-correct () Bool
  (= (>= (- later now) (max2 previous wait))
     (and (>= (- later now) previous) (>= (- later now) wait))))

; Check that the assumptions have a witness before looking for a violation.
(check-sat)
(assert (not (and admission-correct retry-correct scheduling-correct
                  refund-correct change-correct group-correct)))
(check-sat)
