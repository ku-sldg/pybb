(* Derived.v -- theorems reverse-engineered from the fan_step Rust test suite
   (src/lib.rs + tests/tests.rs).  Everything below is derived ONLY from those
   two files.  i64 is modelled by Z; the step functions perform no arithmetic
   (comparisons only), so the transliteration is exact on the i64 subrange and
   the statements below are the natural unbounded generalisations. *)

From Stdlib Require Import ZArith Lia.
Open Scope Z_scope.

(* ------------------------------------------------------------------------ *)
(** * 1. Model (literal transliteration of src/lib.rs)                        *)
(* ------------------------------------------------------------------------ *)

Inductive FanCmd : Set := On | Off.

(* Rust `==` / `!=` on FanCmd (derive(PartialEq)) *)
Definition fan_eqb (a b : FanCmd) : bool :=
  match a, b with
  | On, On => true
  | Off, Off => true
  | _, _ => false
  end.

Lemma fan_eqb_eq : forall a b, fan_eqb a b = true <-> a = b.
Proof. intros [] []; simpl; split; intro H; congruence. Qed.

Lemma fan_eqb_neq : forall a b, fan_eqb a b = false <-> a <> b.
Proof. intros [] []; simpl; split; intro H; congruence. Qed.

Record SetPoint : Set := SetPoint_new { low : Z; high : Z }.

Definition set_point_valid (sp : SetPoint) : bool :=
  (50 <=? low sp) && (low sp <=? high sp) && (high sp <=? 110).

Definition Step : Type := Z -> SetPoint -> FanCmd -> FanCmd.

Definition compute_fan_cmd (temp : Z) (sp : SetPoint) (latest : FanCmd) : FanCmd :=
  if high sp <? temp then On
  else if temp <? low sp then Off
  else latest.

Definition alt_step_b (temp : Z) (sp : SetPoint) (latest : FanCmd) : FanCmd :=
  if temp <? low sp then Off
  else if temp >? high sp then On
  else latest.

Definition alt_step_a (temp : Z) (sp : SetPoint) (latest : FanCmd) : FanCmd :=
  if high sp <? temp then Off
  else if temp <? low sp then Off
  else latest.

(* ------------------------------------------------------------------------ *)
(** * 2. The four checks (tests/tests.rs, c1..c4), abstract in the step fn    *)
(* ------------------------------------------------------------------------ *)

(** Boolean versions: literal transliterations of the Rust closures. *)

Definition c1b (f : Step) (temp : Z) (sp : SetPoint) (latest : FanCmd) : bool :=
  negb (high sp <? temp) || fan_eqb (f temp sp latest) On.

Definition c2b (f : Step) (temp : Z) (sp : SetPoint) (latest : FanCmd) : bool :=
  negb (set_point_valid sp && (temp <? low sp)) || fan_eqb (f temp sp latest) Off.

Definition c3b (f : Step) (temp : Z) (sp : SetPoint) (latest : FanCmd) : bool :=
  negb ((low sp <=? temp) && (temp <=? high sp)) || fan_eqb (f temp sp latest) latest.

Definition c4b (f : Step) (temp : Z) (sp : SetPoint) (latest : FanCmd) : bool :=
  negb (fan_eqb (f temp sp latest) On) || (high sp <? temp) || fan_eqb latest On.

Definition all_checks_b (f : Step) (temp : Z) (sp : SetPoint) (latest : FanCmd) : bool :=
  c1b f temp sp latest && c2b f temp sp latest && c3b f temp sp latest && c4b f temp sp latest.

(** Propositional versions: the universally quantified statements the
    booleans are finite instances of. *)

(* c1: "if hot then On"      -- NO validity hypothesis (as in the Rust)   *)
Definition c1 (f : Step) (temp : Z) (sp : SetPoint) (latest : FanCmd) : Prop :=
  high sp < temp -> f temp sp latest = On.

(* c2: "if valid and cold then Off" -- validity hypothesis (as in the Rust) *)
Definition c2 (f : Step) (temp : Z) (sp : SetPoint) (latest : FanCmd) : Prop :=
  set_point_valid sp = true -> temp < low sp -> f temp sp latest = Off.

(* c3: "inside the closed band, hold"                                     *)
Definition c3 (f : Step) (temp : Z) (sp : SetPoint) (latest : FanCmd) : Prop :=
  low sp <= temp <= high sp -> f temp sp latest = latest.

(* c4: "On only if hot or already On"                                     *)
Definition c4 (f : Step) (temp : Z) (sp : SetPoint) (latest : FanCmd) : Prop :=
  f temp sp latest = On -> high sp < temp \/ latest = On.

Definition all_checks (f : Step) (temp : Z) (sp : SetPoint) (latest : FanCmd) : Prop :=
  c1 f temp sp latest /\ c2 f temp sp latest /\ c3 f temp sp latest /\ c4 f temp sp latest.

(** The boolean checks are exactly the decidable instances of the Props. *)

Lemma c1b_spec : forall f temp sp latest, c1b f temp sp latest = true <-> c1 f temp sp latest.
Proof.
  intros; unfold c1b, c1.
  rewrite Bool.orb_true_iff, Bool.negb_true_iff, Z.ltb_ge, fan_eqb_eq.
  split.
  - intros [H | H] Hlt; [lia | exact H].
  - intro H. destruct (Z.lt_ge_cases (high sp) temp) as [Hlt | Hge]; [right; auto | left; lia].
Qed.

Lemma c2b_spec : forall f temp sp latest, c2b f temp sp latest = true <-> c2 f temp sp latest.
Proof.
  intros; unfold c2b, c2.
  rewrite Bool.orb_true_iff, Bool.negb_true_iff, Bool.andb_false_iff, Z.ltb_ge, fan_eqb_eq.
  split.
  - intros [[Hv | Hl] | Hf] Hv' Hlt; [congruence | lia | exact Hf].
  - intro H. destruct (set_point_valid sp) eqn:Hv.
    + destruct (Z.lt_ge_cases temp (low sp)) as [Hlt | Hge]; [right; auto | left; right; lia].
    + left; left; reflexivity.
Qed.

Lemma c3b_spec : forall f temp sp latest, c3b f temp sp latest = true <-> c3 f temp sp latest.
Proof.
  intros; unfold c3b, c3.
  rewrite Bool.orb_true_iff, Bool.negb_true_iff, Bool.andb_false_iff, !Z.leb_gt, fan_eqb_eq.
  split.
  - intros [[H | H] | H] [Hlo Hhi]; [lia | lia | exact H].
  - intro H.
    destruct (Z.le_gt_cases (low sp) temp) as [Hlo | Hlo]; [ | left; left; lia].
    destruct (Z.le_gt_cases temp (high sp)) as [Hhi | Hhi]; [ | left; right; lia].
    right; auto.
Qed.

Lemma c4b_spec : forall f temp sp latest, c4b f temp sp latest = true <-> c4 f temp sp latest.
Proof.
  intros; unfold c4b, c4.
  rewrite !Bool.orb_true_iff, Bool.negb_true_iff, fan_eqb_neq, Z.ltb_lt, fan_eqb_eq.
  split.
  - intros [[H | H] | H] Hf; [contradiction | left; exact H | right; exact H].
  - intro H. destruct (f temp sp latest) eqn:Hf.
    + destruct (H eq_refl) as [H1 | H1]; [left; right; exact H1 | right; exact H1].
    + left; left; discriminate.
Qed.

Lemma all_checks_b_spec : forall f temp sp latest,
  all_checks_b f temp sp latest = true <-> all_checks f temp sp latest.
Proof.
  intros; unfold all_checks_b, all_checks.
  rewrite !Bool.andb_true_iff, c1b_spec, c2b_spec, c3b_spec, c4b_spec. tauto.
Qed.

(* ------------------------------------------------------------------------ *)
(** * 3. The exhaustive grid of tests/tests.rs (`grid()`), as a predicate     *)
(* ------------------------------------------------------------------------ *)

(* (40..=120).step_by(5) *)
Definition coord (x : Z) : Prop := exists k, 0 <= k <= 16 /\ x = 40 + 5 * k.

(* temp in 30..=130, low and high in coord, latest in {On, Off} *)
Definition on_grid (temp : Z) (sp : SetPoint) (latest : FanCmd) : Prop :=
  30 <= temp <= 130 /\ coord (low sp) /\ coord (high sp).

(* ------------------------------------------------------------------------ *)
(** * 4. Proof automation                                                     *)
(* ------------------------------------------------------------------------ *)

Lemma set_point_valid_iff : forall sp,
  set_point_valid sp = true <-> 50 <= low sp /\ low sp <= high sp /\ high sp <= 110.
Proof.
  intro sp; unfold set_point_valid.
  rewrite !Bool.andb_true_iff, !Z.leb_le. tauto.
Qed.

(* Case-split every `_ <? _` in goal or hypotheses, turning each into an
   arithmetic fact; `>?` is first normalised to `<?`. *)
Ltac zsplit :=
  rewrite ?Z.gtb_ltb in *;
  repeat match goal with
  | |- context [?a <? ?b] =>
      let E := fresh "E" in
      destruct (a <? b) eqn:E; rewrite ?E in *; [apply Z.ltb_lt in E | apply Z.ltb_ge in E]
  | H : context [?a <? ?b] |- _ =>
      let E := fresh "E" in
      destruct (a <? b) eqn:E; rewrite ?E in *; [apply Z.ltb_lt in E | apply Z.ltb_ge in E]
  end; cbn [low high] in *.

Ltac fan :=
  unfold all_checks, c1, c2, c3, c4, compute_fan_cmd, alt_step_a, alt_step_b in *;
  intros;
  repeat match goal with
  | H : set_point_valid _ = true |- _ => apply set_point_valid_iff in H
  end;
  zsplit;
  repeat match goal with
  | H : On = Off |- _ => discriminate H
  | H : Off = On |- _ => discriminate H
  | H : set_point_valid _ = true |- _ => apply set_point_valid_iff in H
  | |- _ -> _ => intro
  | |- _ /\ _ => split
  end;
  try reflexivity; try assumption; try (exfalso; lia); try (left; lia);
  try (right; reflexivity); try (right; assumption); try lia.

(* ------------------------------------------------------------------------ *)
(** * 5. Set-point lemmas (tests aux_a_sampled, aux_a_grid, aux_a_needs_validity) *)
(* ------------------------------------------------------------------------ *)

(* What aux_a really needs is only low <= high ... *)
Theorem aux_a_general : forall temp sp,
  low sp <= high sp -> high sp < temp -> ~ temp < low sp.
Proof. intros; lia. Qed.

(* ... and the test's statement, with the validity hypothesis exactly as written:
   !(set_point_valid(sp) && sp.high < temp) || !(temp < sp.low) *)
Theorem aux_a : forall temp sp,
  set_point_valid sp = true -> high sp < temp -> ~ temp < low sp.
Proof. intros temp sp Hv; apply set_point_valid_iff in Hv; lia. Qed.

(* aux_a_needs_validity, generalised.  The unconditioned statement
   "!(high < temp) || !(temp < low)" has a counterexample ("hot and cold at
   once") exactly for the malformed set points with a gap of at least 2:
   low = high + 1 is malformed but has NO integer strictly between.  (My first
   attempt, with hypothesis high < low, was false and lia caught it.) *)
Theorem aux_a_needs_validity_general : forall sp,
  (exists temp, high sp < temp /\ temp < low sp) <-> high sp + 1 < low sp.
Proof.
  intro sp; split.
  - intros [temp [H1 H2]]; lia.
  - intro H. exists (high sp + 1). lia.
Qed.

Example aux_a_needs_validity :
  let sp := SetPoint_new 100 60 in
  set_point_valid sp = false
  /\ ~ (~ high sp < 80 \/ ~ 80 < low sp)
  /\ (set_point_valid sp = true -> high sp < 80 -> ~ 80 < low sp).
Proof.
  cbv zeta; cbn [low high]. split; [ | split].
  - reflexivity.
  - intros [H | H]; lia.
  - intro H; vm_compute in H; discriminate H.
Qed.

(* ------------------------------------------------------------------------ *)
(** * 6. compute_fan_cmd satisfies c1..c4 unconditionally                     *)
(* ------------------------------------------------------------------------ *)

(* prop_1_sampled, prop_1_grid, prop_1_boundary *)
Theorem compute_c1 : forall temp sp latest, c1 compute_fan_cmd temp sp latest.
Proof. fan. Qed.

(* prop_1_direct: temp = high.saturating_add(delta), delta in 1..=1000,
   prop_assume!(high < temp).  Over Z there is no saturation, and the
   assumption is derivable, so it disappears. *)
Corollary compute_hot_direct : forall sp delta latest,
  1 <= delta -> compute_fan_cmd (high sp + delta) sp latest = On.
Proof. intros. apply compute_c1. lia. Qed.

(* prop_2: the implementation actually only needs low <= high, not full validity *)
Theorem compute_cold_general : forall temp sp latest,
  low sp <= high sp -> temp < low sp -> compute_fan_cmd temp sp latest = Off.
Proof. fan. Qed.

(* prop_2_sampled, prop_2_grid, prop_2_boundary *)
Theorem compute_c2 : forall temp sp latest, c2 compute_fan_cmd temp sp latest.
Proof. fan. Qed.

(* prop_2_direct: valid sp, temp = low - delta, delta in 1..=1000 *)
Corollary compute_cold_direct : forall sp delta latest,
  set_point_valid sp = true -> 1 <= delta -> compute_fan_cmd (low sp - delta) sp latest = Off.
Proof. intros. apply compute_c2; [assumption | lia]. Qed.

(* prop_3_sampled, prop_3_grid, prop_3_endpoints_inclusive, prop_3_direct *)
Theorem compute_c3 : forall temp sp latest, c3 compute_fan_cmd temp sp latest.
Proof. fan. Qed.

(* prop_3_direct's generator precondition: under prop_assume!(low <= high)
   the closed band is non-empty, so the generated temp exists. *)
Lemma band_nonempty : forall sp, low sp <= high sp -> exists temp, low sp <= temp <= high sp.
Proof. intros sp H. exists (low sp). lia. Qed.

(* prop_4_sampled, prop_4_grid *)
Theorem compute_c4 : forall temp sp latest, c4 compute_fan_cmd temp sp latest.
Proof. fan. Qed.

(* prop_4_contra: prop_assume!(!(high < temp)) ==> compute(temp, sp, Off) = Off *)
Corollary compute_c4_contra : forall temp sp,
  ~ high sp < temp -> compute_fan_cmd temp sp Off = Off.
Proof.
  intros temp sp H.
  destruct (compute_fan_cmd temp sp Off) eqn:Hf; [ | reflexivity].
  exfalso. destruct (compute_c4 temp sp Off Hf) as [H1 | H1]; [exact (H H1) | discriminate H1].
Qed.

(* all_props_sampled, all_props_grid *)
Theorem compute_all_checks : forall temp sp latest, all_checks compute_fan_cmd temp sp latest.
Proof.
  intros; unfold all_checks.
  repeat split; [apply compute_c1 | apply compute_c2 | apply compute_c3 | apply compute_c4].
Qed.

(* ... and the literal boolean form the Rust evaluates *)
Corollary compute_all_checks_b : forall temp sp latest,
  all_checks_b compute_fan_cmd temp sp latest = true.
Proof. intros. apply all_checks_b_spec, compute_all_checks. Qed.

(* all_props_grid / prop_*_grid are instances *)
Corollary compute_all_checks_grid : forall temp sp latest,
  on_grid temp sp latest -> all_checks compute_fan_cmd temp sp latest.
Proof. intros. apply compute_all_checks. Qed.

(* Concrete vectors *)
Example hot_vec  : compute_fan_cmd 101 (SetPoint_new 70 90) Off = On.  Proof. reflexivity. Qed.
Example cold_vec : compute_fan_cmd 60  (SetPoint_new 70 90) On  = Off. Proof. reflexivity. Qed.
Example hold_vec : compute_fan_cmd 80  (SetPoint_new 70 90) On  = On.  Proof. reflexivity. Qed.

Example prop_1_boundary :
  compute_fan_cmd 90 (SetPoint_new 70 90) Off = Off /\ compute_fan_cmd 91 (SetPoint_new 70 90) Off = On.
Proof. split; reflexivity. Qed.

Example prop_2_boundary :
  compute_fan_cmd 70 (SetPoint_new 70 90) On = On /\ compute_fan_cmd 69 (SetPoint_new 70 90) On = Off.
Proof. split; reflexivity. Qed.

Example prop_3_endpoints_inclusive : forall latest,
  compute_fan_cmd 70 (SetPoint_new 70 90) latest = latest
  /\ compute_fan_cmd 90 (SetPoint_new 70 90) latest = latest.
Proof. intros []; split; reflexivity. Qed.

(* ------------------------------------------------------------------------ *)
(** * 7. alt_step_a: satisfies c2, c3, c4 everywhere; violates c1 whenever hot *)
(* ------------------------------------------------------------------------ *)

Theorem alt_a_c2 : forall temp sp latest, c2 alt_step_a temp sp latest.
Proof. fan. Qed.

Theorem alt_a_c3 : forall temp sp latest, c3 alt_step_a temp sp latest.
Proof. fan. Qed.

(* second assertion of alt_step_a_fails_exactly_one_check, unbounded *)
Theorem alt_a_c4 : forall temp sp latest, c4 alt_step_a temp sp latest.
Proof. fan. Qed.

(* c1 fails at EVERY point where its antecedent is live *)
Theorem alt_a_violates_c1 : forall temp sp latest,
  high sp < temp -> ~ c1 alt_step_a temp sp latest.
Proof.
  unfold c1, alt_step_a. intros temp sp latest H Hc. specialize (Hc H).
  zsplit; try discriminate; lia.
Qed.

(* alt_step_a differs from compute_fan_cmd exactly on hot inputs (sharpening) *)
Theorem alt_a_differs_iff : forall temp sp latest,
  alt_step_a temp sp latest <> compute_fan_cmd temp sp latest <-> high sp < temp.
Proof.
  intros temp sp latest; unfold alt_step_a, compute_fan_cmd; zsplit; split; intro H;
    try lia; try discriminate; try (exfalso; apply H; reflexivity).
Qed.

(* Precise form of `violated == vec!["c1"]`: on the grid, c1 has a
   counterexample and c2, c3, c4 have none. *)
Theorem alt_a_fails_exactly_one_check :
  (exists temp sp latest, on_grid temp sp latest /\ ~ c1 alt_step_a temp sp latest)
  /\ (forall temp sp latest, on_grid temp sp latest ->
        c2 alt_step_a temp sp latest /\ c3 alt_step_a temp sp latest /\ c4 alt_step_a temp sp latest).
Proof.
  split.
  - exists 95, (SetPoint_new 70 90), Off.
    split.
    + unfold on_grid, coord; cbn [low high].
      split; [lia | split; [exists 6 | exists 10]; lia].
    + apply alt_a_violates_c1. cbn [low high]. lia.
  - intros. repeat split; [apply alt_a_c2 | apply alt_a_c3 | apply alt_a_c4].
Qed.

(* ------------------------------------------------------------------------ *)
(** * 8. alt_step_b: c2, c3, c4 everywhere; c1 (hence all) on well-formed sps *)
(* ------------------------------------------------------------------------ *)

Theorem alt_b_c2 : forall temp sp latest, c2 alt_step_b temp sp latest.
Proof. fan. Qed.

Theorem alt_b_c3 : forall temp sp latest, c3 alt_step_b temp sp latest.
Proof. fan. Qed.

Theorem alt_b_c4 : forall temp sp latest, c4 alt_step_b temp sp latest.
Proof. fan. Qed.

Theorem alt_b_c1_wellformed : forall temp sp latest,
  low sp <= high sp -> c1 alt_step_b temp sp latest.
Proof. fan. Qed.

Theorem alt_b_all_checks_wellformed : forall temp sp latest,
  low sp <= high sp -> all_checks alt_step_b temp sp latest.
Proof.
  intros; unfold all_checks.
  repeat split; [apply alt_b_c1_wellformed; assumption | apply alt_b_c2 | apply alt_b_c3 | apply alt_b_c4].
Qed.

(* alt_step_b_passes_all_checks_on_valid_set_points, unbounded *)
Corollary alt_b_all_checks_valid : forall temp sp latest,
  set_point_valid sp = true -> all_checks alt_step_b temp sp latest.
Proof. intros temp sp latest Hv. apply set_point_valid_iff in Hv. apply alt_b_all_checks_wellformed. lia. Qed.

(* alt_step_b_differs_only_on_malformed_set_points (grid assertion), unbounded *)
Theorem alt_b_agrees_wellformed : forall temp sp latest,
  low sp <= high sp -> compute_fan_cmd temp sp latest = alt_step_b temp sp latest.
Proof. fan. Qed.

(* Sharpening: they differ exactly when hot and cold at once *)
Theorem alt_b_differs_iff : forall temp sp latest,
  compute_fan_cmd temp sp latest <> alt_step_b temp sp latest <-> high sp < temp < low sp.
Proof.
  intros temp sp latest; unfold alt_step_b, compute_fan_cmd; zsplit; split; intro H;
    try lia; try discriminate; try (exfalso; apply H; reflexivity).
Qed.

(* The concrete malformed vector of that test *)
Example alt_b_malformed_vec :
  let sp := SetPoint_new 100 60 in
  compute_fan_cmd 80 sp Off = On
  /\ alt_step_b 80 sp Off = Off
  /\ ~ c1 alt_step_b 80 sp Off.
Proof.
  cbv zeta. split; [reflexivity | split; [reflexivity | ]].
  unfold c1. intro H. specialize (H ltac:(cbn [low high]; lia)).
  vm_compute in H. discriminate H.
Qed.

(* ------------------------------------------------------------------------ *)
(** * 9. What the four checks pin down                                        *)
(* ------------------------------------------------------------------------ *)

(* Any step function satisfying all four checks everywhere agrees with
   compute_fan_cmd on every valid set point.  (Not asserted by a test, but it
   is what makes the check-based test design meaningful; the proof uses only
   c1, c2, c3 and set_point_valid.) *)
Theorem checks_determine_on_valid : forall f : Step,
  (forall temp sp latest, all_checks f temp sp latest) ->
  forall temp sp latest, set_point_valid sp = true -> f temp sp latest = compute_fan_cmd temp sp latest.
Proof.
  intros f Hf temp sp latest Hv.
  destruct (Hf temp sp latest) as [H1 [H2 [H3 H4]]].
  pose proof Hv as Hv'. apply set_point_valid_iff in Hv'.
  unfold c1, c2, c3 in *. unfold compute_fan_cmd. zsplit.
  - apply H1; lia.
  - apply H2; [assumption | lia].
  - apply H3; lia.
Qed.
