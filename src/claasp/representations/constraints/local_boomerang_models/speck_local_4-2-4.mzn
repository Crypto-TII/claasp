% SPECK32/64 single-key local model assembled from CLAASP a85365fa.
% Fixed round split 4-2-4. Bitwise wiring is condensed into indexed constraints.
% Local switch tables and score retain the legacy reference expressions.
include "globals.mzn";
include "table.mzn";

function array[int] of var 0..1: Eq(array[int] of var 0..1: a, array[int] of var 0..1: b, array[int] of var 0..1: c)=
array1d(0..(length(a)-1), [all_equal([a[j],b[j],c[j]]) | j in 0..length(a)-1]);
function array[int] of var 0..2: LShift(array[int] of var 0..2: X, var int:val)=
array1d(0..(length(X)-1), [if j<length(X)-val then X[(j+val) mod length(X)] else 0 endif | j in 0..(length(X)-1)]);

array[0..15] of var 0..1: pre_upper_modadd_0_1_0;
array[0..15] of var 0..1: pre_upper_modadd_0_1_1;
array[0..15] of var 0..1: Shi_pre_upper_modadd_0_1_1 = LShift(pre_upper_modadd_0_1_1,1);
array[0..15] of var 0..1: Shi_pre_upper_modadd_0_1_0 = LShift(pre_upper_modadd_0_1_0,1);
array[0..15] of var 0..1: Shi_upper_modadd_0_1 = LShift(upper_modadd_0_1,1);
array[0..15] of var 0..1: eq_upper_modadd_0_1 = Eq(Shi_pre_upper_modadd_0_1_1, Shi_pre_upper_modadd_0_1_0, Shi_upper_modadd_0_1);
array[0..15] of var 0..1: pre_upper_modadd_1_7_0;
array[0..15] of var 0..1: pre_upper_modadd_1_7_1;
array[0..15] of var 0..1: Shi_pre_upper_modadd_1_7_1 = LShift(pre_upper_modadd_1_7_1,1);
array[0..15] of var 0..1: Shi_pre_upper_modadd_1_7_0 = LShift(pre_upper_modadd_1_7_0,1);
array[0..15] of var 0..1: Shi_upper_modadd_1_7 = LShift(upper_modadd_1_7,1);
array[0..15] of var 0..1: eq_upper_modadd_1_7 = Eq(Shi_pre_upper_modadd_1_7_1, Shi_pre_upper_modadd_1_7_0, Shi_upper_modadd_1_7);
array[0..15] of var 0..1: pre_upper_modadd_2_7_0;
array[0..15] of var 0..1: pre_upper_modadd_2_7_1;
array[0..15] of var 0..1: Shi_pre_upper_modadd_2_7_1 = LShift(pre_upper_modadd_2_7_1,1);
array[0..15] of var 0..1: Shi_pre_upper_modadd_2_7_0 = LShift(pre_upper_modadd_2_7_0,1);
array[0..15] of var 0..1: Shi_upper_modadd_2_7 = LShift(upper_modadd_2_7,1);
array[0..15] of var 0..1: eq_upper_modadd_2_7 = Eq(Shi_pre_upper_modadd_2_7_1, Shi_pre_upper_modadd_2_7_0, Shi_upper_modadd_2_7);
array[0..15] of var 0..1: pre_upper_modadd_3_7_0;
array[0..15] of var 0..1: pre_upper_modadd_3_7_1;
array[0..15] of var 0..1: Shi_pre_upper_modadd_3_7_1 = LShift(pre_upper_modadd_3_7_1,1);
array[0..15] of var 0..1: Shi_pre_upper_modadd_3_7_0 = LShift(pre_upper_modadd_3_7_0,1);
array[0..15] of var 0..1: Shi_upper_modadd_3_7 = LShift(upper_modadd_3_7,1);
array[0..15] of var 0..1: eq_upper_modadd_3_7 = Eq(Shi_pre_upper_modadd_3_7_1, Shi_pre_upper_modadd_3_7_0, Shi_upper_modadd_3_7);
array[0..15] of var 0..1: pre_upper_modadd_4_7_0;
array[0..15] of var 0..1: pre_upper_modadd_4_7_1;
array[0..15] of var 0..1: Shi_pre_upper_modadd_4_7_1 = LShift(pre_upper_modadd_4_7_1,1);
array[0..15] of var 0..1: Shi_pre_upper_modadd_4_7_0 = LShift(pre_upper_modadd_4_7_0,1);
array[0..15] of var 0..1: Shi_upper_modadd_4_7 = LShift(upper_modadd_4_7,1);
array[0..15] of var 0..1: eq_upper_modadd_4_7 = Eq(Shi_pre_upper_modadd_4_7_1, Shi_pre_upper_modadd_4_7_0, Shi_upper_modadd_4_7);
array[0..15] of var 0..1: pre_lower_modadd_4_7_0;
array[0..15] of var 0..1: pre_lower_modadd_4_7_1;
array[0..15] of var 0..1: Shi_pre_lower_modadd_4_7_1 = LShift(pre_lower_modadd_4_7_1,1);
array[0..15] of var 0..1: Shi_pre_lower_modadd_4_7_0 = LShift(pre_lower_modadd_4_7_0,1);
array[0..15] of var 0..1: Shi_lower_modadd_4_7 = LShift(lower_modadd_4_7,1);
array[0..15] of var 0..1: eq_lower_modadd_4_7 = Eq(Shi_pre_lower_modadd_4_7_1, Shi_pre_lower_modadd_4_7_0, Shi_lower_modadd_4_7);
array[0..15] of var 0..1: pre_upper_modadd_5_7_0;
array[0..15] of var 0..1: pre_upper_modadd_5_7_1;
array[0..15] of var 0..1: Shi_pre_upper_modadd_5_7_1 = LShift(pre_upper_modadd_5_7_1,1);
array[0..15] of var 0..1: Shi_pre_upper_modadd_5_7_0 = LShift(pre_upper_modadd_5_7_0,1);
array[0..15] of var 0..1: Shi_upper_modadd_5_7 = LShift(upper_modadd_5_7,1);
array[0..15] of var 0..1: eq_upper_modadd_5_7 = Eq(Shi_pre_upper_modadd_5_7_1, Shi_pre_upper_modadd_5_7_0, Shi_upper_modadd_5_7);
array[0..15] of var 0..1: pre_lower_modadd_5_7_0;
array[0..15] of var 0..1: pre_lower_modadd_5_7_1;
array[0..15] of var 0..1: Shi_pre_lower_modadd_5_7_1 = LShift(pre_lower_modadd_5_7_1,1);
array[0..15] of var 0..1: Shi_pre_lower_modadd_5_7_0 = LShift(pre_lower_modadd_5_7_0,1);
array[0..15] of var 0..1: Shi_lower_modadd_5_7 = LShift(lower_modadd_5_7,1);
array[0..15] of var 0..1: eq_lower_modadd_5_7 = Eq(Shi_pre_lower_modadd_5_7_1, Shi_pre_lower_modadd_5_7_0, Shi_lower_modadd_5_7);
array[0..15] of var 0..1: pre_lower_modadd_6_7_0;
array[0..15] of var 0..1: pre_lower_modadd_6_7_1;
array[0..15] of var 0..1: Shi_pre_lower_modadd_6_7_1 = LShift(pre_lower_modadd_6_7_1,1);
array[0..15] of var 0..1: Shi_pre_lower_modadd_6_7_0 = LShift(pre_lower_modadd_6_7_0,1);
array[0..15] of var 0..1: Shi_lower_modadd_6_7 = LShift(lower_modadd_6_7,1);
array[0..15] of var 0..1: eq_lower_modadd_6_7 = Eq(Shi_pre_lower_modadd_6_7_1, Shi_pre_lower_modadd_6_7_0, Shi_lower_modadd_6_7);
array[0..15] of var 0..1: pre_lower_modadd_7_7_0;
array[0..15] of var 0..1: pre_lower_modadd_7_7_1;
array[0..15] of var 0..1: Shi_pre_lower_modadd_7_7_1 = LShift(pre_lower_modadd_7_7_1,1);
array[0..15] of var 0..1: Shi_pre_lower_modadd_7_7_0 = LShift(pre_lower_modadd_7_7_0,1);
array[0..15] of var 0..1: Shi_lower_modadd_7_7 = LShift(lower_modadd_7_7,1);
array[0..15] of var 0..1: eq_lower_modadd_7_7 = Eq(Shi_pre_lower_modadd_7_7_1, Shi_pre_lower_modadd_7_7_0, Shi_lower_modadd_7_7);
array[0..15] of var 0..1: pre_lower_modadd_8_7_0;
array[0..15] of var 0..1: pre_lower_modadd_8_7_1;
array[0..15] of var 0..1: Shi_pre_lower_modadd_8_7_1 = LShift(pre_lower_modadd_8_7_1,1);
array[0..15] of var 0..1: Shi_pre_lower_modadd_8_7_0 = LShift(pre_lower_modadd_8_7_0,1);
array[0..15] of var 0..1: Shi_lower_modadd_8_7 = LShift(lower_modadd_8_7,1);
array[0..15] of var 0..1: eq_lower_modadd_8_7 = Eq(Shi_pre_lower_modadd_8_7_1, Shi_pre_lower_modadd_8_7_0, Shi_lower_modadd_8_7);
array[0..15] of var 0..1: pre_lower_modadd_9_7_0;
array[0..15] of var 0..1: pre_lower_modadd_9_7_1;
array[0..15] of var 0..1: Shi_pre_lower_modadd_9_7_1 = LShift(pre_lower_modadd_9_7_1,1);
array[0..15] of var 0..1: Shi_pre_lower_modadd_9_7_0 = LShift(pre_lower_modadd_9_7_0,1);
array[0..15] of var 0..1: Shi_lower_modadd_9_7 = LShift(lower_modadd_9_7,1);
array[0..15] of var 0..1: eq_lower_modadd_9_7 = Eq(Shi_pre_lower_modadd_9_7_1, Shi_pre_lower_modadd_9_7_0, Shi_lower_modadd_9_7);
array[0..31] of var 0..1: upper_plaintext;
array[0..63] of var 0..1: upper_key;
array[0..15] of var 0..1: upper_xor_1_5;
array[0..15] of var 0..1: upper_xor_2_5;
array[0..15] of var 0..1: upper_xor_3_5;
array[0..15] of var 0..1: upper_xor_4_5;
array[0..15] of var 0..1: upper_xor_5_5;
array[0..31] of var 0..1: lower_intermediate_output_3_12;
array[0..63] of var 0..1: lower_key;
array[0..15] of var 0..1: lower_xor_4_5;
array[0..15] of var 0..1: lower_xor_5_5;
array[0..15] of var 0..1: lower_xor_6_5;
array[0..15] of var 0..1: lower_xor_7_5;
array[0..15] of var 0..1: lower_xor_8_5;
array[0..15] of var 0..1: lower_xor_9_5;
array[0..15] of var 0..1: upper_rot_0_0;
array[0..15] of var 0..1: upper_modadd_0_1;
array[0..15] of var 0..1: upper_xor_0_2;
array[0..15] of var 0..1: upper_rot_0_3;
array[0..15] of var 0..1: upper_xor_0_4;
array[0..31] of var 0..1: upper_intermediate_output_0_6;
array[0..15] of var 0..1: upper_rot_1_6;
array[0..15] of var 0..1: upper_modadd_1_7;
array[0..15] of var 0..1: upper_xor_1_8;
array[0..15] of var 0..1: upper_rot_1_9;
array[0..15] of var 0..1: upper_xor_1_10;
array[0..31] of var 0..1: upper_intermediate_output_1_12;
array[0..15] of var 0..1: upper_rot_2_6;
array[0..15] of var 0..1: upper_modadd_2_7;
array[0..15] of var 0..1: upper_xor_2_8;
array[0..15] of var 0..1: upper_rot_2_9;
array[0..15] of var 0..1: upper_xor_2_10;
array[0..31] of var 0..1: upper_intermediate_output_2_12;
array[0..15] of var 0..1: upper_rot_3_6;
array[0..15] of var 0..1: upper_modadd_3_7;
array[0..15] of var 0..1: upper_xor_3_8;
array[0..15] of var 0..1: upper_rot_3_9;
array[0..15] of var 0..1: upper_xor_3_10;
array[0..31] of var 0..1: upper_intermediate_output_3_12;
array[0..15] of var 0..1: upper_rot_4_6;
array[0..15] of var 0..1: upper_modadd_4_7;
array[0..15] of var 0..1: upper_xor_4_8;
array[0..15] of var 0..1: upper_rot_4_9;
array[0..15] of var 0..1: upper_xor_4_10;
array[0..31] of var 0..1: upper_intermediate_output_4_12;
array[0..15] of var 0..1: lower_rot_4_6;
array[0..15] of var 0..1: lower_modadd_4_7;
array[0..15] of var 0..1: lower_xor_4_8;
array[0..15] of var 0..1: lower_rot_4_9;
array[0..15] of var 0..1: lower_xor_4_10;
array[0..31] of var 0..1: lower_intermediate_output_4_12;
array[0..15] of var 0..1: upper_rot_5_6;
array[0..15] of var 0..1: upper_modadd_5_7;
array[0..15] of var 0..1: upper_xor_5_8;
array[0..15] of var 0..1: upper_rot_5_9;
array[0..15] of var 0..1: upper_xor_5_10;
array[0..31] of var 0..1: upper_intermediate_output_5_12;
array[0..15] of var 0..1: lower_rot_5_6;
array[0..15] of var 0..1: lower_modadd_5_7;
array[0..15] of var 0..1: lower_xor_5_8;
array[0..15] of var 0..1: lower_rot_5_9;
array[0..15] of var 0..1: lower_xor_5_10;
array[0..31] of var 0..1: lower_intermediate_output_5_12;
array[0..15] of var 0..1: lower_rot_6_6;
array[0..15] of var 0..1: lower_modadd_6_7;
array[0..15] of var 0..1: lower_xor_6_8;
array[0..15] of var 0..1: lower_rot_6_9;
array[0..15] of var 0..1: lower_xor_6_10;
array[0..31] of var 0..1: lower_intermediate_output_6_12;
array[0..15] of var 0..1: lower_rot_7_6;
array[0..15] of var 0..1: lower_modadd_7_7;
array[0..15] of var 0..1: lower_xor_7_8;
array[0..15] of var 0..1: lower_rot_7_9;
array[0..15] of var 0..1: lower_xor_7_10;
array[0..31] of var 0..1: lower_intermediate_output_7_12;
array[0..15] of var 0..1: lower_rot_8_6;
array[0..15] of var 0..1: lower_modadd_8_7;
array[0..15] of var 0..1: lower_xor_8_8;
array[0..15] of var 0..1: lower_rot_8_9;
array[0..15] of var 0..1: lower_xor_8_10;
array[0..31] of var 0..1: lower_intermediate_output_8_12;
array[0..15] of var 0..1: lower_rot_9_6;
array[0..15] of var 0..1: lower_modadd_9_7;
array[0..15] of var 0..1: lower_xor_9_8;
array[0..15] of var 0..1: lower_rot_9_9;
array[0..15] of var 0..1: lower_xor_9_10;
array[0..31] of var 0..1: lower_cipher_output_9_12;
array[0..5] of var 0..3200: upper_p;
array[0..5] of var 0..3200: lower_p;
array[0..1] of var 0..3200: middle_p;
var int: upper_weight = upper_p[0] + upper_p[1] + upper_p[2] + upper_p[3];
var int: lower_weight = lower_p[2] + lower_p[3] + lower_p[4] + lower_p[5];
var int: middle_weight = sum(middle_p);
var int: weight = 2 * upper_weight + middle_weight + 2 * lower_weight;
constraint forall(i in 0..15)(upper_rot_0_0[i] = upper_plaintext[(i + 9) mod 16]);
constraint forall(i in 0..15)(pre_upper_modadd_0_1_0[i] = upper_rot_0_0[i]);
constraint forall(i in 0..15)(pre_upper_modadd_0_1_1[i] = upper_plaintext[i + 16]);
constraint forall(j in 0..15)(if eq_upper_modadd_0_1[j] = 1 then (sum([pre_upper_modadd_0_1_1[j], pre_upper_modadd_0_1_0[j], upper_modadd_0_1[j]]) mod 2) = Shi_pre_upper_modadd_0_1_0[j] else true endif) /\ upper_p[0] = 1600-100 * sum(eq_upper_modadd_0_1);
constraint forall(i in 0..15)(upper_xor_0_2[i] = (upper_modadd_0_1[i] + upper_key[i + 48]) mod 2);
constraint upper_rot_0_3[0] = upper_plaintext[18];
constraint upper_rot_0_3[1] = upper_plaintext[19];
constraint upper_rot_0_3[2] = upper_plaintext[20];
constraint upper_rot_0_3[3] = upper_plaintext[21];
constraint upper_rot_0_3[4] = upper_plaintext[22];
constraint upper_rot_0_3[5] = upper_plaintext[23];
constraint upper_rot_0_3[6] = upper_plaintext[24];
constraint upper_rot_0_3[7] = upper_plaintext[25];
constraint upper_rot_0_3[8] = upper_plaintext[26];
constraint upper_rot_0_3[9] = upper_plaintext[27];
constraint upper_rot_0_3[10] = upper_plaintext[28];
constraint upper_rot_0_3[11] = upper_plaintext[29];
constraint upper_rot_0_3[12] = upper_plaintext[30];
constraint upper_rot_0_3[13] = upper_plaintext[31];
constraint upper_rot_0_3[14] = upper_plaintext[16];
constraint upper_rot_0_3[15] = upper_plaintext[17];
constraint forall(i in 0..15)(upper_xor_0_4[i] = (upper_xor_0_2[i] + upper_rot_0_3[i]) mod 2);
constraint forall(i in 0..15)(upper_intermediate_output_0_6[i] = upper_xor_0_2[i]);
constraint forall(i in 0..15)(upper_intermediate_output_0_6[i + 16] = upper_xor_0_4[i]);
constraint forall(i in 0..15)(upper_rot_1_6[i] = upper_xor_0_2[(i + 9) mod 16]);
constraint forall(i in 0..15)(pre_upper_modadd_1_7_0[i] = upper_rot_1_6[i]);
constraint forall(i in 0..15)(pre_upper_modadd_1_7_1[i] = upper_xor_0_4[i]);
constraint forall(j in 0..15)(if eq_upper_modadd_1_7[j] = 1 then (sum([pre_upper_modadd_1_7_1[j], pre_upper_modadd_1_7_0[j], upper_modadd_1_7[j]]) mod 2) = Shi_pre_upper_modadd_1_7_0[j] else true endif) /\ upper_p[1] = 1600-100 * sum(eq_upper_modadd_1_7);
constraint forall(i in 0..15)(upper_xor_1_8[i] = (upper_modadd_1_7[i] + upper_xor_1_5[i]) mod 2);
constraint forall(i in 0..15)(upper_rot_1_9[i] = upper_xor_0_4[(i + 2) mod 16]);
constraint forall(i in 0..15)(upper_xor_1_10[i] = (upper_xor_1_8[i] + upper_rot_1_9[i]) mod 2);
constraint forall(i in 0..15)(upper_intermediate_output_1_12[i] = upper_xor_1_8[i]);
constraint forall(i in 0..15)(upper_intermediate_output_1_12[i + 16] = upper_xor_1_10[i]);
constraint forall(i in 0..15)(upper_rot_2_6[i] = upper_xor_1_8[(i + 9) mod 16]);
constraint forall(i in 0..15)(pre_upper_modadd_2_7_0[i] = upper_rot_2_6[i]);
constraint forall(i in 0..15)(pre_upper_modadd_2_7_1[i] = upper_xor_1_10[i]);
constraint forall(j in 0..15)(if eq_upper_modadd_2_7[j] = 1 then (sum([pre_upper_modadd_2_7_1[j], pre_upper_modadd_2_7_0[j], upper_modadd_2_7[j]]) mod 2) = Shi_pre_upper_modadd_2_7_0[j] else true endif) /\ upper_p[2] = 1600-100 * sum(eq_upper_modadd_2_7);
constraint forall(i in 0..15)(upper_xor_2_8[i] = (upper_modadd_2_7[i] + upper_xor_2_5[i]) mod 2);
constraint forall(i in 0..15)(upper_rot_2_9[i] = upper_xor_1_10[(i + 2) mod 16]);
constraint forall(i in 0..15)(upper_xor_2_10[i] = (upper_xor_2_8[i] + upper_rot_2_9[i]) mod 2);
constraint forall(i in 0..15)(upper_intermediate_output_2_12[i] = upper_xor_2_8[i]);
constraint forall(i in 0..15)(upper_intermediate_output_2_12[i + 16] = upper_xor_2_10[i]);
constraint forall(i in 0..15)(upper_rot_3_6[i] = upper_xor_2_8[(i + 9) mod 16]);
constraint forall(i in 0..15)(pre_upper_modadd_3_7_0[i] = upper_rot_3_6[i]);
constraint forall(i in 0..15)(pre_upper_modadd_3_7_1[i] = upper_xor_2_10[i]);
constraint forall(j in 0..15)(if eq_upper_modadd_3_7[j] = 1 then (sum([pre_upper_modadd_3_7_1[j], pre_upper_modadd_3_7_0[j], upper_modadd_3_7[j]]) mod 2) = Shi_pre_upper_modadd_3_7_0[j] else true endif) /\ upper_p[3] = 1600-100 * sum(eq_upper_modadd_3_7);
constraint forall(i in 0..15)(upper_xor_3_8[i] = (upper_modadd_3_7[i] + upper_xor_3_5[i]) mod 2);
constraint forall(i in 0..15)(upper_rot_3_9[i] = upper_xor_2_10[(i + 2) mod 16]);
constraint forall(i in 0..15)(upper_xor_3_10[i] = (upper_xor_3_8[i] + upper_rot_3_9[i]) mod 2);
constraint forall(i in 0..15)(upper_intermediate_output_3_12[i] = upper_xor_3_8[i]);
constraint forall(i in 0..15)(upper_intermediate_output_3_12[i + 16] = upper_xor_3_10[i]);
constraint forall(i in 0..15)(upper_rot_4_6[i] = upper_xor_3_8[(i + 9) mod 16]);
constraint forall(i in 0..15)(pre_upper_modadd_4_7_0[i] = upper_rot_4_6[i]);
constraint forall(i in 0..15)(pre_upper_modadd_4_7_1[i] = upper_xor_3_10[i]);
constraint forall(j in 0..15)(if eq_upper_modadd_4_7[j] = 1 then (sum([pre_upper_modadd_4_7_1[j], pre_upper_modadd_4_7_0[j], upper_modadd_4_7[j]]) mod 2) = Shi_pre_upper_modadd_4_7_0[j] else true endif) /\ upper_p[4] = 1600-100 * sum(eq_upper_modadd_4_7);
constraint forall(i in 0..15)(upper_xor_4_8[i] = (upper_modadd_4_7[i] + upper_xor_4_5[i]) mod 2);
constraint forall(i in 0..15)(upper_rot_4_9[i] = upper_xor_3_10[(i + 2) mod 16]);
constraint forall(i in 0..15)(upper_xor_4_10[i] = (upper_xor_4_8[i] + upper_rot_4_9[i]) mod 2);
constraint forall(i in 0..15)(upper_intermediate_output_4_12[i] = upper_xor_4_8[i]);
constraint forall(i in 0..15)(upper_intermediate_output_4_12[i + 16] = upper_xor_4_10[i]);
constraint forall(i in 0..15)(lower_rot_4_6[i] = lower_intermediate_output_3_12[(i + 9) mod 16]);
constraint forall(i in 0..15)(pre_lower_modadd_4_7_0[i] = lower_rot_4_6[i]);
constraint forall(i in 0..15)(pre_lower_modadd_4_7_1[i] = lower_intermediate_output_3_12[i + 16]);
constraint forall(j in 0..15)(if eq_lower_modadd_4_7[j] = 1 then (sum([pre_lower_modadd_4_7_1[j], pre_lower_modadd_4_7_0[j], lower_modadd_4_7[j]]) mod 2) = Shi_pre_lower_modadd_4_7_0[j] else true endif) /\ lower_p[0] = 1600-100 * sum(eq_lower_modadd_4_7);
constraint forall(i in 0..15)(lower_xor_4_8[i] = (lower_modadd_4_7[i] + lower_xor_4_5[i]) mod 2);
constraint lower_rot_4_9[0] = lower_intermediate_output_3_12[18];
constraint lower_rot_4_9[1] = lower_intermediate_output_3_12[19];
constraint lower_rot_4_9[2] = lower_intermediate_output_3_12[20];
constraint lower_rot_4_9[3] = lower_intermediate_output_3_12[21];
constraint lower_rot_4_9[4] = lower_intermediate_output_3_12[22];
constraint lower_rot_4_9[5] = lower_intermediate_output_3_12[23];
constraint lower_rot_4_9[6] = lower_intermediate_output_3_12[24];
constraint lower_rot_4_9[7] = lower_intermediate_output_3_12[25];
constraint lower_rot_4_9[8] = lower_intermediate_output_3_12[26];
constraint lower_rot_4_9[9] = lower_intermediate_output_3_12[27];
constraint lower_rot_4_9[10] = lower_intermediate_output_3_12[28];
constraint lower_rot_4_9[11] = lower_intermediate_output_3_12[29];
constraint lower_rot_4_9[12] = lower_intermediate_output_3_12[30];
constraint lower_rot_4_9[13] = lower_intermediate_output_3_12[31];
constraint lower_rot_4_9[14] = lower_intermediate_output_3_12[16];
constraint lower_rot_4_9[15] = lower_intermediate_output_3_12[17];
constraint forall(i in 0..15)(lower_xor_4_10[i] = (lower_xor_4_8[i] + lower_rot_4_9[i]) mod 2);
constraint forall(i in 0..15)(lower_intermediate_output_4_12[i] = lower_xor_4_8[i]);
constraint forall(i in 0..15)(lower_intermediate_output_4_12[i + 16] = lower_xor_4_10[i]);
constraint forall(i in 0..15)(upper_rot_5_6[i] = upper_xor_4_8[(i + 9) mod 16]);
constraint forall(i in 0..15)(pre_upper_modadd_5_7_0[i] = upper_rot_5_6[i]);
constraint forall(i in 0..15)(pre_upper_modadd_5_7_1[i] = upper_xor_4_10[i]);
constraint forall(j in 0..15)(if eq_upper_modadd_5_7[j] = 1 then (sum([pre_upper_modadd_5_7_1[j], pre_upper_modadd_5_7_0[j], upper_modadd_5_7[j]]) mod 2) = Shi_pre_upper_modadd_5_7_0[j] else true endif) /\ upper_p[5] = 1600-100 * sum(eq_upper_modadd_5_7);
constraint forall(i in 0..15)(upper_xor_5_8[i] = (upper_modadd_5_7[i] + upper_xor_5_5[i]) mod 2);
constraint forall(i in 0..15)(upper_rot_5_9[i] = upper_xor_4_10[(i + 2) mod 16]);
constraint forall(i in 0..15)(upper_xor_5_10[i] = (upper_xor_5_8[i] + upper_rot_5_9[i]) mod 2);
constraint forall(i in 0..15)(upper_intermediate_output_5_12[i] = upper_xor_5_8[i]);
constraint forall(i in 0..15)(upper_intermediate_output_5_12[i + 16] = upper_xor_5_10[i]);
constraint forall(i in 0..15)(lower_rot_5_6[i] = lower_xor_4_8[(i + 9) mod 16]);
constraint forall(i in 0..15)(pre_lower_modadd_5_7_0[i] = lower_rot_5_6[i]);
constraint forall(i in 0..15)(pre_lower_modadd_5_7_1[i] = lower_xor_4_10[i]);
constraint forall(j in 0..15)(if eq_lower_modadd_5_7[j] = 1 then (sum([pre_lower_modadd_5_7_1[j], pre_lower_modadd_5_7_0[j], lower_modadd_5_7[j]]) mod 2) = Shi_pre_lower_modadd_5_7_0[j] else true endif) /\ lower_p[1] = 1600-100 * sum(eq_lower_modadd_5_7);
constraint forall(i in 0..15)(lower_xor_5_8[i] = (lower_modadd_5_7[i] + lower_xor_5_5[i]) mod 2);
constraint forall(i in 0..15)(lower_rot_5_9[i] = lower_xor_4_10[(i + 2) mod 16]);
constraint forall(i in 0..15)(lower_xor_5_10[i] = (lower_xor_5_8[i] + lower_rot_5_9[i]) mod 2);
constraint forall(i in 0..15)(lower_intermediate_output_5_12[i] = lower_xor_5_8[i]);
constraint forall(i in 0..15)(lower_intermediate_output_5_12[i + 16] = lower_xor_5_10[i]);
constraint forall(i in 0..15)(lower_rot_6_6[i] = lower_xor_5_8[(i + 9) mod 16]);
constraint forall(i in 0..15)(pre_lower_modadd_6_7_0[i] = lower_rot_6_6[i]);
constraint forall(i in 0..15)(pre_lower_modadd_6_7_1[i] = lower_xor_5_10[i]);
constraint forall(j in 0..15)(if eq_lower_modadd_6_7[j] = 1 then (sum([pre_lower_modadd_6_7_1[j], pre_lower_modadd_6_7_0[j], lower_modadd_6_7[j]]) mod 2) = Shi_pre_lower_modadd_6_7_0[j] else true endif) /\ lower_p[2] = 1600-100 * sum(eq_lower_modadd_6_7);
constraint forall(i in 0..15)(lower_xor_6_8[i] = (lower_modadd_6_7[i] + lower_xor_6_5[i]) mod 2);
constraint forall(i in 0..15)(lower_rot_6_9[i] = lower_xor_5_10[(i + 2) mod 16]);
constraint forall(i in 0..15)(lower_xor_6_10[i] = (lower_xor_6_8[i] + lower_rot_6_9[i]) mod 2);
constraint forall(i in 0..15)(lower_intermediate_output_6_12[i] = lower_xor_6_8[i]);
constraint forall(i in 0..15)(lower_intermediate_output_6_12[i + 16] = lower_xor_6_10[i]);
constraint forall(i in 0..15)(lower_rot_7_6[i] = lower_xor_6_8[(i + 9) mod 16]);
constraint forall(i in 0..15)(pre_lower_modadd_7_7_0[i] = lower_rot_7_6[i]);
constraint forall(i in 0..15)(pre_lower_modadd_7_7_1[i] = lower_xor_6_10[i]);
constraint forall(j in 0..15)(if eq_lower_modadd_7_7[j] = 1 then (sum([pre_lower_modadd_7_7_1[j], pre_lower_modadd_7_7_0[j], lower_modadd_7_7[j]]) mod 2) = Shi_pre_lower_modadd_7_7_0[j] else true endif) /\ lower_p[3] = 1600-100 * sum(eq_lower_modadd_7_7);
constraint forall(i in 0..15)(lower_xor_7_8[i] = (lower_modadd_7_7[i] + lower_xor_7_5[i]) mod 2);
constraint forall(i in 0..15)(lower_rot_7_9[i] = lower_xor_6_10[(i + 2) mod 16]);
constraint forall(i in 0..15)(lower_xor_7_10[i] = (lower_xor_7_8[i] + lower_rot_7_9[i]) mod 2);
constraint forall(i in 0..15)(lower_intermediate_output_7_12[i] = lower_xor_7_8[i]);
constraint forall(i in 0..15)(lower_intermediate_output_7_12[i + 16] = lower_xor_7_10[i]);
constraint forall(i in 0..15)(lower_rot_8_6[i] = lower_xor_7_8[(i + 9) mod 16]);
constraint forall(i in 0..15)(pre_lower_modadd_8_7_0[i] = lower_rot_8_6[i]);
constraint forall(i in 0..15)(pre_lower_modadd_8_7_1[i] = lower_xor_7_10[i]);
constraint forall(j in 0..15)(if eq_lower_modadd_8_7[j] = 1 then (sum([pre_lower_modadd_8_7_1[j], pre_lower_modadd_8_7_0[j], lower_modadd_8_7[j]]) mod 2) = Shi_pre_lower_modadd_8_7_0[j] else true endif) /\ lower_p[4] = 1600-100 * sum(eq_lower_modadd_8_7);
constraint forall(i in 0..15)(lower_xor_8_8[i] = (lower_modadd_8_7[i] + lower_xor_8_5[i]) mod 2);
constraint forall(i in 0..15)(lower_rot_8_9[i] = lower_xor_7_10[(i + 2) mod 16]);
constraint forall(i in 0..15)(lower_xor_8_10[i] = (lower_xor_8_8[i] + lower_rot_8_9[i]) mod 2);
constraint forall(i in 0..15)(lower_intermediate_output_8_12[i] = lower_xor_8_8[i]);
constraint forall(i in 0..15)(lower_intermediate_output_8_12[i + 16] = lower_xor_8_10[i]);
constraint forall(i in 0..15)(lower_rot_9_6[i] = lower_xor_8_8[(i + 9) mod 16]);
constraint forall(i in 0..15)(pre_lower_modadd_9_7_0[i] = lower_rot_9_6[i]);
constraint forall(i in 0..15)(pre_lower_modadd_9_7_1[i] = lower_xor_8_10[i]);
constraint forall(j in 0..15)(if eq_lower_modadd_9_7[j] = 1 then (sum([pre_lower_modadd_9_7_1[j], pre_lower_modadd_9_7_0[j], lower_modadd_9_7[j]]) mod 2) = Shi_pre_lower_modadd_9_7_0[j] else true endif) /\ lower_p[5] = 1600-100 * sum(eq_lower_modadd_9_7);
constraint forall(i in 0..15)(lower_xor_9_8[i] = (lower_modadd_9_7[i] + lower_xor_9_5[i]) mod 2);
constraint forall(i in 0..15)(lower_rot_9_9[i] = lower_xor_8_10[(i + 2) mod 16]);
constraint forall(i in 0..15)(lower_xor_9_10[i] = (lower_xor_9_8[i] + lower_rot_9_9[i]) mod 2);
constraint forall(i in 0..15)(lower_cipher_output_9_12[i] = lower_xor_9_8[i]);
constraint forall(i in 0..15)(lower_cipher_output_9_12[i + 16] = lower_xor_9_10[i]);
constraint only_large_switch_ubct_enum(array1d(0..16-1, [pre_upper_modadd_4_7_0[15],pre_upper_modadd_4_7_0[14],pre_upper_modadd_4_7_0[13],pre_upper_modadd_4_7_0[12],pre_upper_modadd_4_7_0[11],pre_upper_modadd_4_7_0[10],pre_upper_modadd_4_7_0[9],pre_upper_modadd_4_7_0[8],pre_upper_modadd_4_7_0[7],pre_upper_modadd_4_7_0[6],pre_upper_modadd_4_7_0[5],pre_upper_modadd_4_7_0[4],pre_upper_modadd_4_7_0[3],pre_upper_modadd_4_7_0[2],pre_upper_modadd_4_7_0[1],pre_upper_modadd_4_7_0[0]]), array1d(0..16-1, [pre_upper_modadd_4_7_1[15],pre_upper_modadd_4_7_1[14],pre_upper_modadd_4_7_1[13],pre_upper_modadd_4_7_1[12],pre_upper_modadd_4_7_1[11],pre_upper_modadd_4_7_1[10],pre_upper_modadd_4_7_1[9],pre_upper_modadd_4_7_1[8],pre_upper_modadd_4_7_1[7],pre_upper_modadd_4_7_1[6],pre_upper_modadd_4_7_1[5],pre_upper_modadd_4_7_1[4],pre_upper_modadd_4_7_1[3],pre_upper_modadd_4_7_1[2],pre_upper_modadd_4_7_1[1],pre_upper_modadd_4_7_1[0]]), array1d(0..16-1, [lower_modadd_4_7[15],lower_modadd_4_7[14],lower_modadd_4_7[13],lower_modadd_4_7[12],lower_modadd_4_7[11],lower_modadd_4_7[10],lower_modadd_4_7[9],lower_modadd_4_7[8],lower_modadd_4_7[7],lower_modadd_4_7[6],lower_modadd_4_7[5],lower_modadd_4_7[4],lower_modadd_4_7[3],lower_modadd_4_7[2],lower_modadd_4_7[1],lower_modadd_4_7[0]]), array1d(0..16-1, [pre_lower_modadd_4_7_1[15],pre_lower_modadd_4_7_1[14],pre_lower_modadd_4_7_1[13],pre_lower_modadd_4_7_1[12],pre_lower_modadd_4_7_1[11],pre_lower_modadd_4_7_1[10],pre_lower_modadd_4_7_1[9],pre_lower_modadd_4_7_1[8],pre_lower_modadd_4_7_1[7],pre_lower_modadd_4_7_1[6],pre_lower_modadd_4_7_1[5],pre_lower_modadd_4_7_1[4],pre_lower_modadd_4_7_1[3],pre_lower_modadd_4_7_1[2],pre_lower_modadd_4_7_1[1],pre_lower_modadd_4_7_1[0]]), array1d(0..16-1, [upper_modadd_4_7[15],upper_modadd_4_7[14],upper_modadd_4_7[13],upper_modadd_4_7[12],upper_modadd_4_7[11],upper_modadd_4_7[10],upper_modadd_4_7[9],upper_modadd_4_7[8],upper_modadd_4_7[7],upper_modadd_4_7[6],upper_modadd_4_7[5],upper_modadd_4_7[4],upper_modadd_4_7[3],upper_modadd_4_7[2],upper_modadd_4_7[1],upper_modadd_4_7[0]]), 8, 16) = true;
constraint ubct_compute(array1d(0..16-1, [pre_upper_modadd_4_7_0[0],pre_upper_modadd_4_7_0[1],pre_upper_modadd_4_7_0[2],pre_upper_modadd_4_7_0[3],pre_upper_modadd_4_7_0[4],pre_upper_modadd_4_7_0[5],pre_upper_modadd_4_7_0[6],pre_upper_modadd_4_7_0[7],pre_upper_modadd_4_7_0[8],pre_upper_modadd_4_7_0[9],pre_upper_modadd_4_7_0[10],pre_upper_modadd_4_7_0[11],pre_upper_modadd_4_7_0[12],pre_upper_modadd_4_7_0[13],pre_upper_modadd_4_7_0[14],pre_upper_modadd_4_7_0[15]]), array1d(0..16-1, [pre_upper_modadd_4_7_1[0],pre_upper_modadd_4_7_1[1],pre_upper_modadd_4_7_1[2],pre_upper_modadd_4_7_1[3],pre_upper_modadd_4_7_1[4],pre_upper_modadd_4_7_1[5],pre_upper_modadd_4_7_1[6],pre_upper_modadd_4_7_1[7],pre_upper_modadd_4_7_1[8],pre_upper_modadd_4_7_1[9],pre_upper_modadd_4_7_1[10],pre_upper_modadd_4_7_1[11],pre_upper_modadd_4_7_1[12],pre_upper_modadd_4_7_1[13],pre_upper_modadd_4_7_1[14],pre_upper_modadd_4_7_1[15]]), array1d(0..16-1, [lower_modadd_4_7[0],lower_modadd_4_7[1],lower_modadd_4_7[2],lower_modadd_4_7[3],lower_modadd_4_7[4],lower_modadd_4_7[5],lower_modadd_4_7[6],lower_modadd_4_7[7],lower_modadd_4_7[8],lower_modadd_4_7[9],lower_modadd_4_7[10],lower_modadd_4_7[11],lower_modadd_4_7[12],lower_modadd_4_7[13],lower_modadd_4_7[14],lower_modadd_4_7[15]]), array1d(0..16-1, [pre_lower_modadd_4_7_1[0],pre_lower_modadd_4_7_1[1],pre_lower_modadd_4_7_1[2],pre_lower_modadd_4_7_1[3],pre_lower_modadd_4_7_1[4],pre_lower_modadd_4_7_1[5],pre_lower_modadd_4_7_1[6],pre_lower_modadd_4_7_1[7],pre_lower_modadd_4_7_1[8],pre_lower_modadd_4_7_1[9],pre_lower_modadd_4_7_1[10],pre_lower_modadd_4_7_1[11],pre_lower_modadd_4_7_1[12],pre_lower_modadd_4_7_1[13],pre_lower_modadd_4_7_1[14],pre_lower_modadd_4_7_1[15]]), array1d(0..16-1, [upper_modadd_4_7[0],upper_modadd_4_7[1],upper_modadd_4_7[2],upper_modadd_4_7[3],upper_modadd_4_7[4],upper_modadd_4_7[5],upper_modadd_4_7[6],upper_modadd_4_7[7],upper_modadd_4_7[8],upper_modadd_4_7[9],upper_modadd_4_7[10],upper_modadd_4_7[11],upper_modadd_4_7[12],upper_modadd_4_7[13],upper_modadd_4_7[14],upper_modadd_4_7[15]]), 16, middle_p[0]);
constraint only_large_switch_lbct_enum(array1d(0..16-1, [pre_upper_modadd_5_7_0[15],pre_upper_modadd_5_7_0[14],pre_upper_modadd_5_7_0[13],pre_upper_modadd_5_7_0[12],pre_upper_modadd_5_7_0[11],pre_upper_modadd_5_7_0[10],pre_upper_modadd_5_7_0[9],pre_upper_modadd_5_7_0[8],pre_upper_modadd_5_7_0[7],pre_upper_modadd_5_7_0[6],pre_upper_modadd_5_7_0[5],pre_upper_modadd_5_7_0[4],pre_upper_modadd_5_7_0[3],pre_upper_modadd_5_7_0[2],pre_upper_modadd_5_7_0[1],pre_upper_modadd_5_7_0[0]]), array1d(0..16-1, [pre_upper_modadd_5_7_1[15],pre_upper_modadd_5_7_1[14],pre_upper_modadd_5_7_1[13],pre_upper_modadd_5_7_1[12],pre_upper_modadd_5_7_1[11],pre_upper_modadd_5_7_1[10],pre_upper_modadd_5_7_1[9],pre_upper_modadd_5_7_1[8],pre_upper_modadd_5_7_1[7],pre_upper_modadd_5_7_1[6],pre_upper_modadd_5_7_1[5],pre_upper_modadd_5_7_1[4],pre_upper_modadd_5_7_1[3],pre_upper_modadd_5_7_1[2],pre_upper_modadd_5_7_1[1],pre_upper_modadd_5_7_1[0]]), array1d(0..16-1, [lower_modadd_5_7[15],lower_modadd_5_7[14],lower_modadd_5_7[13],lower_modadd_5_7[12],lower_modadd_5_7[11],lower_modadd_5_7[10],lower_modadd_5_7[9],lower_modadd_5_7[8],lower_modadd_5_7[7],lower_modadd_5_7[6],lower_modadd_5_7[5],lower_modadd_5_7[4],lower_modadd_5_7[3],lower_modadd_5_7[2],lower_modadd_5_7[1],lower_modadd_5_7[0]]), array1d(0..16-1, [pre_lower_modadd_5_7_1[15],pre_lower_modadd_5_7_1[14],pre_lower_modadd_5_7_1[13],pre_lower_modadd_5_7_1[12],pre_lower_modadd_5_7_1[11],pre_lower_modadd_5_7_1[10],pre_lower_modadd_5_7_1[9],pre_lower_modadd_5_7_1[8],pre_lower_modadd_5_7_1[7],pre_lower_modadd_5_7_1[6],pre_lower_modadd_5_7_1[5],pre_lower_modadd_5_7_1[4],pre_lower_modadd_5_7_1[3],pre_lower_modadd_5_7_1[2],pre_lower_modadd_5_7_1[1],pre_lower_modadd_5_7_1[0]]), array1d(0..16-1, [pre_lower_modadd_5_7_0[15],pre_lower_modadd_5_7_0[14],pre_lower_modadd_5_7_0[13],pre_lower_modadd_5_7_0[12],pre_lower_modadd_5_7_0[11],pre_lower_modadd_5_7_0[10],pre_lower_modadd_5_7_0[9],pre_lower_modadd_5_7_0[8],pre_lower_modadd_5_7_0[7],pre_lower_modadd_5_7_0[6],pre_lower_modadd_5_7_0[5],pre_lower_modadd_5_7_0[4],pre_lower_modadd_5_7_0[3],pre_lower_modadd_5_7_0[2],pre_lower_modadd_5_7_0[1],pre_lower_modadd_5_7_0[0]]), 8, 16) = true;
constraint lbct_compute(array1d(0..16-1, [pre_upper_modadd_5_7_0[0],pre_upper_modadd_5_7_0[1],pre_upper_modadd_5_7_0[2],pre_upper_modadd_5_7_0[3],pre_upper_modadd_5_7_0[4],pre_upper_modadd_5_7_0[5],pre_upper_modadd_5_7_0[6],pre_upper_modadd_5_7_0[7],pre_upper_modadd_5_7_0[8],pre_upper_modadd_5_7_0[9],pre_upper_modadd_5_7_0[10],pre_upper_modadd_5_7_0[11],pre_upper_modadd_5_7_0[12],pre_upper_modadd_5_7_0[13],pre_upper_modadd_5_7_0[14],pre_upper_modadd_5_7_0[15]]), array1d(0..16-1, [pre_upper_modadd_5_7_1[0],pre_upper_modadd_5_7_1[1],pre_upper_modadd_5_7_1[2],pre_upper_modadd_5_7_1[3],pre_upper_modadd_5_7_1[4],pre_upper_modadd_5_7_1[5],pre_upper_modadd_5_7_1[6],pre_upper_modadd_5_7_1[7],pre_upper_modadd_5_7_1[8],pre_upper_modadd_5_7_1[9],pre_upper_modadd_5_7_1[10],pre_upper_modadd_5_7_1[11],pre_upper_modadd_5_7_1[12],pre_upper_modadd_5_7_1[13],pre_upper_modadd_5_7_1[14],pre_upper_modadd_5_7_1[15]]), array1d(0..16-1, [lower_modadd_5_7[0],lower_modadd_5_7[1],lower_modadd_5_7[2],lower_modadd_5_7[3],lower_modadd_5_7[4],lower_modadd_5_7[5],lower_modadd_5_7[6],lower_modadd_5_7[7],lower_modadd_5_7[8],lower_modadd_5_7[9],lower_modadd_5_7[10],lower_modadd_5_7[11],lower_modadd_5_7[12],lower_modadd_5_7[13],lower_modadd_5_7[14],lower_modadd_5_7[15]]), array1d(0..16-1, [pre_lower_modadd_5_7_1[0],pre_lower_modadd_5_7_1[1],pre_lower_modadd_5_7_1[2],pre_lower_modadd_5_7_1[3],pre_lower_modadd_5_7_1[4],pre_lower_modadd_5_7_1[5],pre_lower_modadd_5_7_1[6],pre_lower_modadd_5_7_1[7],pre_lower_modadd_5_7_1[8],pre_lower_modadd_5_7_1[9],pre_lower_modadd_5_7_1[10],pre_lower_modadd_5_7_1[11],pre_lower_modadd_5_7_1[12],pre_lower_modadd_5_7_1[13],pre_lower_modadd_5_7_1[14],pre_lower_modadd_5_7_1[15]]), array1d(0..16-1, [pre_lower_modadd_5_7_0[0],pre_lower_modadd_5_7_0[1],pre_lower_modadd_5_7_0[2],pre_lower_modadd_5_7_0[3],pre_lower_modadd_5_7_0[4],pre_lower_modadd_5_7_0[5],pre_lower_modadd_5_7_0[6],pre_lower_modadd_5_7_0[7],pre_lower_modadd_5_7_0[8],pre_lower_modadd_5_7_0[9],pre_lower_modadd_5_7_0[10],pre_lower_modadd_5_7_0[11],pre_lower_modadd_5_7_0[12],pre_lower_modadd_5_7_0[13],pre_lower_modadd_5_7_0[14],pre_lower_modadd_5_7_0[15]]), 16, middle_p[1]);
    int: num_workers_ubct = 4;
    int: num_rows_ubct = 32;
    int: num_cols_last_table_ubct = 7;
    int: num_cols_ubct = 10;

    array[0..num_workers_ubct-1,0..num_rows_ubct-1,0..num_cols_ubct-1] of 0..1: ubct_table =
         array3d(0..num_workers_ubct-1,0..num_rows_ubct-1,0..num_cols_ubct-1,
      [
        0, 0, 0, 0, 0, 1, 0, 0, 0, 0,
        1, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 1, 0, 0, 0, 0, 0, 0, 0, 0,
        1, 1, 0, 0, 0, 1, 1, 0, 0, 1,
        0, 0, 1, 0, 0, 1, 0, 1, 0, 1,
        1, 0, 1, 0, 0, 0, 0, 0, 0, 0,
        0, 1, 1, 0, 0, 0, 0, 0, 0, 0,
        1, 1, 1, 0, 0, 0, 0, 0, 0, 0,
        0, 0, 0, 1, 0, 1, 0, 1, 0, 1,
        1, 0, 0, 1, 0, 0, 0, 0, 0, 0,
        0, 1, 0, 1, 0, 0, 0, 0, 0, 0,
        1, 1, 0, 1, 0, 1, 0, 0, 1, 1,
        0, 0, 1, 1, 0, 1, 0, 1, 0, 1,
        1, 0, 1, 1, 0, 0, 0, 0, 0, 0,
        0, 1, 1, 1, 0, 0, 0, 0, 0, 0,
        1, 1, 1, 1, 0, 0, 0, 0, 0, 0,
        0, 0, 0, 0, 1, 0, 0, 0, 0, 0,
        1, 0, 0, 0, 1, 1, 1, 0, 0, 1,
        0, 1, 0, 0, 1, 1, 1, 0, 0, 1,
        1, 1, 0, 0, 1, 0, 0, 0, 0, 0,
        0, 0, 1, 0, 1, 0, 0, 0, 0, 0,
        1, 0, 1, 0, 1, 1, 0, 0, 1, 1,
        0, 1, 1, 0, 1, 0, 0, 0, 0, 0,
        1, 1, 1, 0, 1, 0, 0, 0, 0, 0,
        0, 0, 0, 1, 1, 0, 0, 0, 0, 0,
        1, 0, 0, 1, 1, 0, 0, 0, 0, 0,
        0, 1, 0, 1, 1, 0, 0, 0, 0, 0,
        1, 1, 0, 1, 1, 0, 0, 0, 0, 0,
        0, 0, 1, 1, 1, 0, 0, 0, 0, 0,
        1, 0, 1, 1, 1, 0, 0, 0, 0, 0,
        0, 1, 1, 1, 1, 1, 0, 0, 1, 1,
        1, 1, 1, 1, 1, 0, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        1, 0, 0, 0, 0, 1, 1, 0, 0, 1,
        0, 1, 0, 0, 0, 1, 1, 0, 0, 1,
        1, 1, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0, 1, 0, 0, 0, 0, 0, 0, 0,
        1, 0, 1, 0, 0, 0, 0, 0, 0, 0,
        0, 1, 1, 0, 0, 0, 1, 1, 0, 1,
        1, 1, 1, 0, 0, 0, 0, 0, 0, 0,
        0, 0, 0, 1, 0, 0, 0, 0, 0, 0,
        1, 0, 0, 1, 0, 0, 0, 0, 0, 0,
        0, 1, 0, 1, 0, 0, 0, 0, 0, 0,
        1, 1, 0, 1, 0, 0, 0, 0, 0, 0,
        0, 0, 1, 1, 0, 0, 0, 0, 0, 0,
        1, 0, 1, 1, 0, 0, 1, 1, 0, 1,
        0, 1, 1, 1, 0, 0, 0, 0, 0, 0,
        1, 1, 1, 1, 0, 0, 0, 0, 0, 0,
        0, 0, 0, 0, 1, 1, 1, 0, 0, 1,
        1, 0, 0, 0, 1, 0, 0, 0, 0, 0,
        0, 1, 0, 0, 1, 0, 0, 0, 0, 0,
        1, 1, 0, 0, 1, 0, 1, 0, 0, 0,
        0, 0, 1, 0, 1, 0, 0, 0, 0, 0,
        1, 0, 1, 0, 1, 0, 0, 0, 0, 0,
        0, 1, 1, 0, 1, 0, 0, 0, 0, 0,
        1, 1, 1, 0, 1, 0, 1, 0, 1, 1,
        0, 0, 0, 1, 1, 0, 1, 1, 0, 1,
        1, 0, 0, 1, 1, 0, 0, 0, 0, 0,
        0, 1, 0, 1, 1, 0, 0, 0, 0, 0,
        1, 1, 0, 1, 1, 0, 1, 0, 1, 1,
        0, 0, 1, 1, 1, 0, 0, 0, 0, 0,
        1, 0, 1, 1, 1, 0, 0, 0, 0, 0,
        0, 1, 1, 1, 1, 0, 0, 0, 0, 0,
        1, 1, 1, 1, 1, 0, 1, 0, 1, 1,
        0, 0, 0, 0, 0, 1, 0, 1, 0, 1,
        1, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 1, 0, 0, 0, 0, 0, 0, 0, 0,
        1, 1, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0, 1, 0, 0, 1, 0, 1, 0, 1,
        1, 0, 1, 0, 0, 0, 0, 0, 0, 0,
        0, 1, 1, 0, 0, 0, 0, 0, 0, 0,
        1, 1, 1, 0, 0, 0, 1, 1, 0, 1,
        0, 0, 0, 1, 0, 1, 0, 1, 0, 1,
        1, 0, 0, 1, 0, 0, 0, 0, 0, 0,
        0, 1, 0, 1, 0, 0, 0, 0, 0, 0,
        1, 1, 0, 1, 0, 0, 0, 0, 0, 0,
        0, 0, 1, 1, 0, 0, 0, 1, 0, 0,
        1, 0, 1, 1, 0, 0, 0, 0, 0, 0,
        0, 1, 1, 1, 0, 0, 0, 0, 0, 0,
        1, 1, 1, 1, 0, 0, 0, 1, 1, 1,
        0, 0, 0, 0, 1, 0, 0, 0, 0, 0,
        1, 0, 0, 0, 1, 0, 0, 0, 0, 0,
        0, 1, 0, 0, 1, 0, 1, 1, 0, 1,
        1, 1, 0, 0, 1, 0, 0, 0, 0, 0,
        0, 0, 1, 0, 1, 0, 0, 0, 0, 0,
        1, 0, 1, 0, 1, 0, 0, 0, 0, 0,
        0, 1, 1, 0, 1, 0, 0, 0, 0, 0,
        1, 1, 1, 0, 1, 0, 0, 0, 0, 0,
        0, 0, 0, 1, 1, 0, 0, 0, 0, 0,
        1, 0, 0, 1, 1, 0, 1, 1, 0, 1,
        0, 1, 0, 1, 1, 0, 0, 0, 0, 0,
        1, 1, 0, 1, 1, 0, 0, 0, 0, 0,
        0, 0, 1, 1, 1, 0, 0, 0, 0, 0,
        1, 0, 1, 1, 1, 0, 0, 1, 1, 1,
        0, 1, 1, 1, 1, 0, 0, 1, 1, 1,
        1, 1, 1, 1, 1, 0, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        1, 0, 0, 0, 0, 1, 0, 0, 1, 1,
        0, 1, 0, 0, 0, 0, 0, 0, 0, 0,
        1, 1, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0, 1, 0, 0, 0, 0, 0, 0, 0,
        1, 0, 1, 0, 0, 0, 0, 0, 0, 0,
        0, 1, 1, 0, 0, 0, 0, 0, 0, 0,
        1, 1, 1, 0, 0, 0, 0, 0, 0, 0,
        0, 0, 0, 1, 0, 0, 0, 0, 0, 0,
        1, 0, 0, 1, 0, 0, 0, 0, 0, 0,
        0, 1, 0, 1, 0, 1, 0, 0, 1, 1,
        1, 1, 0, 1, 0, 0, 0, 0, 0, 0,
        0, 0, 1, 1, 0, 0, 0, 0, 0, 0,
        1, 0, 1, 1, 0, 0, 0, 1, 1, 1,
        0, 1, 1, 1, 0, 0, 0, 1, 1, 1,
        1, 1, 1, 1, 0, 0, 0, 0, 0, 0,
        0, 0, 0, 0, 1, 0, 0, 0, 0, 0,
        1, 0, 0, 0, 1, 0, 0, 0, 0, 0,
        0, 1, 0, 0, 1, 0, 0, 0, 0, 0,
        1, 1, 0, 0, 1, 0, 1, 0, 1, 1,
        0, 0, 1, 0, 1, 1, 0, 0, 1, 1,
        1, 0, 1, 0, 1, 0, 0, 0, 0, 0,
        0, 1, 1, 0, 1, 0, 0, 0, 0, 0,
        1, 1, 1, 0, 1, 0, 1, 0, 1, 1,
        0, 0, 0, 1, 1, 0, 0, 0, 0, 0,
        1, 0, 0, 1, 1, 0, 0, 0, 0, 0,
        0, 1, 0, 1, 1, 0, 0, 0, 0, 0,
        1, 1, 0, 1, 1, 0, 1, 0, 1, 1,
        0, 0, 1, 1, 1, 0, 0, 1, 1, 1,
        1, 0, 1, 1, 1, 0, 0, 0, 0, 0,
        0, 1, 1, 1, 1, 0, 0, 0, 0, 0,
        1, 1, 1, 1, 1, 0, 0, 0, 1, 0
    ]);

    array[0..7,0..num_cols_last_table_ubct-1] of 0..1: last_table_ubct =
         array2d(0..7,0..num_cols_last_table_ubct-1,
      [
         0, 0, 0, 1, 0, 1, 0,
         1, 0, 0, 0, 1, 0, 1,
         0, 1, 0, 0, 1, 0, 1,
         1, 1, 0, 1, 0, 1, 0,
         0, 0, 1, 0, 1, 0, 1,
         1, 0, 1, 1, 0, 1, 0,
         0, 1, 1, 1, 0, 1, 0,
         1, 1, 1, 0, 1, 0, 1
      ]);


    predicate only_large_switch_ubct_enum(
      array[int] of var 0..1: d_l,
      array[int] of var 0..1:d_r,
      array[int] of var 0..1: n_l,
      array[int] of var 0..1:n_r,
      array[int] of var 0..1:d_ll,
      int: half_num,
      int: branch_size,
    ) =
        let {
            array[0..branch_size - 1, 0..3] of var bool: dp ,
            array[0..branch_size - 2] of var bool: is_half ;
            array[0..branch_size-2, 0..15] of var bool: matrix;
            array[0..branch_size-2, 0..3] of var bool: half_size;
            array[0..branch_size-2] of var bool: if_enforced;
            array[0..branch_size-2, 0..3] of var bool: enforced_literals;
            array[0..branch_size-2, 0..15] of var bool: literals;
            array[0..3] of var bool: last_literals;
            array[0..6] of var bool: is_valid;
        } in
        (sum(is_half) <= half_num) /\
        (dp[0, 0] == true) /\
        (dp[0, 1] == false) /\
        (dp[0, 2] == false) /\
        (dp[0, 3] == false) /\
        forall(i in 0..branch_size-2) (
            forall(cn in 0..3) (
                 let {
                    array[0..9] of var 0..1: column = array1d(0..9, [d_l[i], d_r[i], n_l[i], n_r[i], d_ll[i], matrix[i, 0*4+cn], matrix[i, 1*4+cn], matrix[i,2*4+cn], matrix[i, 3*4+cn], half_size[i, cn]])
                } in
                bv_assign_ubct(column, cn)
            ) /\
            (
                dp[i + 1, 0] \/ dp[i + 1, 1] \/ dp[i + 1, 2] \/ dp[i + 1, 3]
            ) /\
            (if_enforced[i] == not(is_half[i])) /\
            forall(j in 0..3) (
                (not(if_enforced[i]) \/ not(dp[i,j]) \/ matrix[i, j*4+j]) /\
                (not(if_enforced[i]) \/ not(dp[i,j]) \/ dp[i+1,j]) /\
                sum([not(if_enforced[i]), not(dp[i,j]), matrix[i, j * 4 + j]]) >= 1 /\
                sum([not(if_enforced[i]), not(dp[i,j]), dp[i + 1,j]]) >= 1
            ) /\
            forall(j in 0..3) (
                (enforced_literals[i,j] -> (not(matrix[i,j * 4 + j]) /\ dp[i,j])) /\
                (not(enforced_literals[i,j]) -> (matrix[i,j * 4 + j] \/ not(dp[i,j])))
            ) /\
            (
                if_enforced[i] \/ enforced_literals[i,0] \/ enforced_literals[i,1] \/ enforced_literals[i,2] \/ enforced_literals[i,3]
            ) /\
            forall(r in 0..3) (
                forall(cc in 0..3) (
                    (literals[i, r * 4 + cc] -> (matrix[i, r * 4 + cc] /\ dp[i, cc])) /\
                    (not(literals[i, r * 4 + cc]) -> (not(matrix[i,r * 4 + cc]) \/ not(dp[i,cc]))) /\
                    (matrix[i,r * 4 + cc] >=  literals[i,r * 4 + cc]) /\
                    (dp[i,cc] >=           literals[i,r * 4 + cc])  /\
                    sum([ literals[i, r * 4 + cc], true ]) >= sum([ matrix[i, r * 4 + cc], dp[i,cc] ])
                ) /\
                (
                    dp[i + 1,r] -> (literals[i,r * 4 + 0] \/ literals[i,r * 4 + 1] \/ literals[i,r * 4 + 2] \/ literals[i,r * 4 + 3])
                ) /\
                (
                    not(dp[i + 1,r]) -> (not(literals[i,r * 4 + 0]) /\ not(literals[i,r * 4 + 1]) /\ not(literals[i,r * 4 + 2]) /\ not(literals[i,r * 4 + 3]))
                ) /\
                forall(li in 0..3) (
                    dp[i + 1,r] >= literals[i, r * 4 + li]
                ) /\
                (
                    sum([ literals[i,r * 4 + 0], literals[i,r * 4 + 1], literals[i,r * 4 + 2], literals[i,r * 4 + 3] ]) >= dp[i + 1,r]
                )
            )
        ) /\
        (
            is_valid[0] == d_l[branch_size - 1] /\
            is_valid[1] == d_r[branch_size - 1] /\
            is_valid[2] == d_ll[branch_size -1]
        ) /\
            (bv_assign_last_table_ubct(is_valid))
        /\
        forall(i in 0..3) (
            (
                last_literals[i] -> (dp[branch_size-1,i] /\ is_valid[3 + i])
            ) /\
            (
                not(last_literals[i]) -> (not(dp[branch_size-1,i]) \/ not(is_valid[3 + i]))
            )
        ) /\
        (
            last_literals[0] \/ last_literals[1] \/ last_literals[2] \/ last_literals[3]
        );

        predicate bv_assign_ubct(array[0..num_cols_ubct-1] of var 0..1: column, int: index) =
        let {
            array[int] of set of int: indices = [index..index, 0..num_rows_ubct-1, 0..num_cols_ubct-1];
            array[int,int] of int: extracted_from_table = slice_2d(ubct_table, indices, 0..num_rows_ubct-1, 0..num_cols_ubct-1);
        } in
        table(column, extracted_from_table);

        predicate bv_assign_last_table_ubct(
            array[0..num_cols_last_table_ubct-1] of var bool: is_valid
        ) =  table(is_valid, last_table_ubct);


        array[0..31, 0..3, 0..3] of 0..4: tables_ubct = array3d(0..31, 0..3, 0..3,
[
 4, 0, 2, 0,
 0, 0, 0, 0,
 0, 0, 2, 0,
 0, 0, 0, 0,

 0, 2, 0, 2,
 0, 2, 0, 0,
 0, 0, 0, 0,
 0, 0, 0, 2,

 0, 2, 0, 0,
 0, 2, 0, 0,
 0, 0, 0, 0,
 0, 0, 0, 0,

 2, 0, 0, 0,
 2, 0, 0, 0,
 0, 0, 0, 0,
 0, 0, 0, 0,

 2, 0, 2, 0,
 0, 0, 0, 0,
 2, 0, 2, 0,
 0, 0, 0, 0,

 0, 0, 0, 0,
 0, 0, 0, 0,
 0, 0, 0, 0,
 0, 0, 0, 0,

 0, 0, 0, 0,
 0, 2, 0, 0,
 0, 2, 0, 0,
 0, 0, 0, 0,

 0, 0, 0, 0,
 0, 0, 2, 0,
 0, 0, 2, 0,
 0, 0, 0, 0,

 2, 0, 2, 0,
 0, 0, 0, 0,
 2, 0, 2, 0,
 0, 0, 0, 0,

 0, 0, 0, 0,
 0, 0, 0, 0,
 0, 0, 0, 0,
 0, 0, 0, 0,

 0, 0, 0, 2,
 0, 0, 0, 0,
 0, 0, 0, 0,
 0, 0, 0, 2,

 2, 0, 0, 0,
 0, 0, 0, 0,
 0, 0, 0, 0,
 2, 0, 0, 0,

 2, 0, 0, 0,
 0, 0, 0, 0,
 2, 0, 4, 0,
 0, 0, 0, 0,

 0, 0, 0, 0,
 0, 2, 0, 0,
 0, 2, 0, 2,
 0, 0, 0, 2,

 0, 0, 0, 0,
 0, 0, 0, 0,
 0, 0, 0, 2,
 0, 0, 0, 2,

 0, 0, 0, 0,
 0, 0, 0, 0,
 0, 0, 2, 0,
 0, 0, 2, 0,

 0, 2, 0, 0,
 0, 2, 0, 0,
 0, 0, 0, 0,
 0, 0, 0, 0,

 2, 0, 0, 0,
 2, 0, 0, 0,
 0, 0, 0, 0,
 0, 0, 0, 0,

 2, 0, 0, 0,
 2, 0, 2, 0,
 0, 0, 2, 0,
 0, 0, 0, 0,

 0, 0, 0, 0,
 0, 4, 0, 2,
 0, 0, 0, 0,
 0, 0, 0, 2,

 0, 0, 0, 2,
 0, 0, 0, 0,
 0, 0, 0, 0,
 0, 0, 0, 2,

 2, 0, 0, 0,
 0, 0, 0, 0,
 0, 0, 0, 0,
 2, 0, 0, 0,

 0, 0, 0, 0,
 0, 0, 0, 0,
 0, 0, 0, 0,
 0, 0, 0, 0,

 0, 0, 0, 0,
 0, 2, 0, 2,
 0, 0, 0, 0,
 0, 2, 0, 2,

 0, 0, 0, 0,
 0, 2, 0, 0,
 0, 2, 0, 0,
 0, 0, 0, 0,

 0, 0, 0, 0,
 0, 0, 2, 0,
 0, 0, 2, 0,
 0, 0, 0, 0,

 0, 0, 0, 0,
 0, 0, 0, 0,
 0, 0, 0, 0,
 0, 0, 0, 0,

 0, 0, 0, 0,
 0, 2, 0, 2,
 0, 0, 0, 0,
 0, 2, 0, 2,

 0, 0, 0, 0,
 0, 0, 0, 0,
 0, 0, 0, 2,
 0, 0, 0, 2,

 0, 0, 0, 0,
 0, 0, 0, 0,
 0, 0, 2, 0,
 0, 0, 2, 0,

 2, 0, 0, 0,
 0, 0, 0, 0,
 0, 0, 2, 0,
 2, 0, 2, 0,

 0, 0, 0, 0,
 0, 2, 0, 0,
 0, 0, 0, 0,
 0, 2, 0, 4]);

array[0..3,0..1] of 0..1: valid_state_ubct = array2d(0..3,0..1,
 [ 0,0,
   1,0,
   1,1,
   0,1
]);

predicate ubct_compute(
    array[0..15] of var 0..1: d_l,
    array[0..15] of var 0..1: d_r,
    array[0..15] of var 0..1: n_l,
    array[0..15] of var 0..1: n_r,
    array[0..15] of var 0..1: d_ll,
    int: branch_size,
    var 0..3200: ubct_minus_log_2
) =
let {
    array[1..branch_size-1,0..3] of var 0.0..1.0: dp_ubct;
    array[1..branch_size-1] of var 0..31: tmp0;
    var 0.0..1.0: ubct_value;
} in
(
    (
        tmp0[1] == d_ll[branch_size-1]*16 + n_r[branch_size-1]*8 + n_l[branch_size-1]*4 + d_r[branch_size-1]*2 + d_l[branch_size-1]*1
    ) /\
    forall(j in 0..3)(
        dp_ubct[1,j] == int2float(tables_ubct[tmp0[1],j,0]) / 4.0
    ) /\
    forall(i in 2..branch_size-1)(
        tmp0[i] == d_ll[branch_size-i]*16 + n_r[branch_size-i]*8 + n_l[branch_size-i]*4 + d_r[branch_size-i]*2 + d_l[branch_size-i]*1
    ) /\
    forall(i in 2..branch_size-1, j in 0..3)(
            dp_ubct[i,j] == sum(k in 0..3)(
                 dp_ubct[i-1,k] * int2float(tables_ubct[tmp0[i],j,k])
            ) / 4.0
    ) /\
    (
        ubct_value == sum(state in 0..3)(
                                if (((valid_state_ubct[state,0] + valid_state_ubct[state,1] + d_ll[0] + d_r[0] + d_l[0]) mod 2) == 0)
                                    then dp_ubct[branch_size-1,state]
                                else 0
                                endif
        )
    ) /\
    (
        approx_prob_log(ubct_value,ubct_minus_log_2)
    )
);
    int: num_workers_lbct = 8;
    int: num_rows_lbct = 32;
    int: num_cols_last_table_lbct = 11;
    int: num_cols_lbct = 15;

    array[0..num_workers_lbct-1,0..num_rows_lbct-1,0..num_cols_lbct-1] of 0..1: lbct_table =
         array3d(0..num_workers_lbct-1,0..num_rows_lbct-1,0..num_cols_lbct-1,
      [
         0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0,
         1, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 1, 0, 1, 0,
         0, 1, 0, 0, 0, 1, 0, 0, 0, 0, 0, 1, 0, 1, 0,
         1, 1, 0, 0, 0, 1, 0, 0, 0, 0, 0, 1, 0, 1, 0,
         0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
         1, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
         0, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
         1, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
         0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
         1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
         0, 1, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
         1, 1, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
         0, 0, 1, 1, 0, 1, 0, 1, 0, 0, 0, 0, 0, 1, 0,
         1, 0, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
         0, 1, 1, 1, 0, 1, 0, 0, 0, 1, 0, 0, 0, 1, 0,
         1, 1, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
         0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
         1, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
         0, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
         1, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
         0, 0, 1, 0, 1, 1, 0, 1, 0, 0, 0, 0, 0, 1, 0,
         1, 0, 1, 0, 1, 1, 0, 0, 0, 1, 0, 0, 0, 1, 0,
         0, 1, 1, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
         1, 1, 1, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
         0, 0, 0, 1, 1, 1, 0, 1, 0, 0, 0, 0, 0, 1, 0,
         1, 0, 0, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
         0, 1, 0, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
         1, 1, 0, 1, 1, 1, 0, 0, 0, 1, 0, 0, 0, 1, 0,
         0, 0, 1, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
         1, 0, 1, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
         0, 1, 1, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
         1, 1, 1, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
         1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
         0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
         1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
         0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
         1, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
         0, 1, 1, 0, 0, 0, 1, 1, 0, 0, 1, 1, 0, 1, 1,
         1, 1, 1, 0, 0, 0, 1, 0, 1, 1, 0, 1, 0, 1, 1,
         0, 0, 0, 1, 0, 0, 1, 1, 0, 0, 1, 1, 0, 1, 1,
         1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
         0, 1, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
         1, 1, 0, 1, 0, 0, 1, 0, 1, 1, 0, 1, 0, 1, 1,
         0, 0, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
         1, 0, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
         0, 1, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
         1, 1, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
         0, 0, 0, 0, 1, 1, 1, 0, 0, 0, 0, 1, 1, 1, 1,
         1, 0, 0, 0, 1, 1, 1, 0, 0, 0, 0, 0, 0, 1, 0,
         0, 1, 0, 0, 1, 1, 1, 0, 0, 0, 0, 1, 1, 1, 1,
         1, 1, 0, 0, 1, 0, 1, 0, 0, 0, 0, 1, 0, 1, 0,
         0, 0, 1, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
         1, 0, 1, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
         0, 1, 1, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
         1, 1, 1, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
         0, 0, 0, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
         1, 0, 0, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
         0, 1, 0, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
         1, 1, 0, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
         0, 0, 1, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
         1, 0, 1, 1, 1, 0, 1, 1, 0, 0, 0, 0, 0, 1, 0,
         0, 1, 1, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
         1, 1, 1, 1, 1, 0, 1, 0, 0, 1, 0, 0, 0, 1, 0,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
         1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
         0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
         1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
         0, 0, 1, 0, 0, 1, 0, 1, 0, 0, 0, 0, 0, 1, 0,
         1, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
         0, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
         1, 1, 1, 0, 0, 0, 0, 1, 0, 0, 0, 1, 0, 1, 0,
         0, 0, 0, 1, 0, 1, 0, 1, 0, 0, 0, 0, 0, 1, 0,
         1, 0, 0, 1, 0, 0, 0, 1, 0, 0, 0, 1, 0, 1, 0,
         0, 1, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
         1, 1, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
         0, 0, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
         1, 0, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
         0, 1, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
         1, 1, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
         0, 0, 0, 0, 1, 1, 0, 1, 0, 0, 0, 0, 0, 1, 0,
         1, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
         0, 1, 0, 0, 1, 0, 0, 1, 0, 0, 0, 1, 0, 1, 0,
         1, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
         0, 0, 1, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
         1, 0, 1, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
         0, 1, 1, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
         1, 1, 1, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
         0, 0, 0, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
         1, 0, 0, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
         0, 1, 0, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
         1, 1, 0, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
         0, 0, 1, 1, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0,
         1, 0, 1, 1, 1, 0, 0, 1, 0, 1, 0, 0, 0, 1, 0,
         0, 1, 1, 1, 1, 0, 0, 1, 0, 1, 0, 0, 0, 1, 0,
         1, 1, 1, 1, 1, 0, 0, 1, 0, 1, 0, 0, 0, 1, 0,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
         1, 0, 0, 0, 0, 1, 0, 0, 1, 0, 0, 0, 0, 1, 0,
         0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
         1, 1, 0, 0, 0, 0, 0, 0, 1, 0, 0, 1, 0, 1, 0,
         0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
         1, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
         0, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
         1, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
         0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
         1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
         0, 1, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
         1, 1, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
         0, 0, 1, 1, 0, 0, 0, 1, 1, 1, 1, 0, 0, 1, 1,
         1, 0, 1, 1, 0, 0, 0, 1, 1, 0, 0, 0, 0, 1, 0,
         0, 1, 1, 1, 0, 0, 0, 1, 1, 1, 1, 0, 0, 1, 1,
         1, 1, 1, 1, 0, 0, 0, 0, 1, 1, 0, 0, 0, 1, 0,
         0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
         1, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
         0, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
         1, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
         0, 0, 1, 0, 1, 1, 0, 0, 1, 1, 0, 0, 1, 1, 1,
         1, 0, 1, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
         0, 1, 1, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
         1, 1, 1, 0, 1, 0, 1, 0, 1, 1, 0, 1, 0, 1, 1,
         0, 0, 0, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
         1, 0, 0, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
         0, 1, 0, 1, 1, 1, 0, 0, 1, 1, 0, 0, 1, 1, 1,
         1, 1, 0, 1, 1, 0, 1, 0, 1, 1, 0, 1, 0, 1, 1,
         0, 0, 1, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
         1, 0, 1, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
         0, 1, 1, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
         1, 1, 1, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
         1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
         0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
         1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
         0, 0, 1, 0, 0, 1, 0, 0, 0, 1, 0, 0, 0, 1, 0,
         1, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
         0, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
         1, 1, 1, 0, 0, 0, 0, 0, 0, 1, 0, 1, 0, 1, 0,
         0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
         1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
         0, 1, 0, 1, 0, 1, 0, 0, 0, 1, 0, 0, 0, 1, 0,
         1, 1, 0, 1, 0, 0, 0, 0, 0, 1, 0, 1, 0, 1, 0,
         0, 0, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
         1, 0, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
         0, 1, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
         1, 1, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
         0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
         1, 0, 0, 0, 1, 1, 0, 0, 0, 1, 0, 0, 0, 1, 0,
         0, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
         1, 1, 0, 0, 1, 0, 0, 0, 0, 1, 0, 1, 0, 1, 0,
         0, 0, 1, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
         1, 0, 1, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
         0, 1, 1, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
         1, 1, 1, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
         0, 0, 0, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
         1, 0, 0, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
         0, 1, 0, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
         1, 1, 0, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
         0, 0, 1, 1, 1, 0, 0, 1, 0, 1, 0, 0, 0, 1, 0,
         1, 0, 1, 1, 1, 0, 0, 1, 0, 1, 0, 0, 0, 1, 0,
         0, 1, 1, 1, 1, 0, 0, 1, 0, 1, 0, 0, 0, 1, 0,
         1, 1, 1, 1, 1, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 1, 0, 0, 1, 0,
         1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
         0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 0, 1, 0,
         1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
         0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
         1, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
         0, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
         1, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
         0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
         1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
         0, 1, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
         1, 1, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
         0, 0, 1, 1, 0, 0, 0, 1, 0, 0, 1, 0, 0, 1, 0,
         1, 0, 1, 1, 0, 0, 0, 1, 1, 1, 1, 0, 0, 1, 1,
         0, 1, 1, 1, 0, 0, 0, 0, 0, 1, 1, 0, 0, 1, 0,
         1, 1, 1, 1, 0, 0, 0, 1, 1, 1, 1, 0, 0, 1, 1,
         0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
         1, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
         0, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
         1, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
         0, 0, 1, 0, 1, 1, 0, 1, 0, 0, 1, 0, 1, 1, 1,
         1, 0, 1, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
         0, 1, 1, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
         1, 1, 1, 0, 1, 0, 1, 1, 0, 0, 1, 1, 0, 1, 1,
         0, 0, 0, 1, 1, 1, 0, 1, 0, 0, 1, 0, 1, 1, 1,
         1, 0, 0, 1, 1, 0, 1, 1, 0, 0, 1, 1, 0, 1, 1,
         0, 1, 0, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
         1, 1, 0, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
         0, 0, 1, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
         1, 0, 1, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
         0, 1, 1, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
         1, 1, 1, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 1, 0, 1, 0,
         1, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 1, 0, 1, 0,
         0, 1, 0, 0, 0, 1, 0, 0, 0, 0, 0, 1, 0, 1, 0,
         1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0,
         0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
         1, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
         0, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
         1, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
         0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
         1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
         0, 1, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
         1, 1, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
         0, 0, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
         1, 0, 1, 1, 0, 0, 0, 1, 0, 0, 0, 1, 0, 1, 0,
         0, 1, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
         1, 1, 1, 1, 0, 0, 0, 0, 0, 1, 0, 1, 0, 1, 0,
         0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
         1, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
         0, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
         1, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
         0, 0, 1, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
         1, 0, 1, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
         0, 1, 1, 0, 1, 0, 0, 1, 0, 0, 0, 1, 0, 1, 0,
         1, 1, 1, 0, 1, 0, 0, 0, 0, 1, 0, 1, 0, 1, 0,
         0, 0, 0, 1, 1, 0, 0, 1, 0, 0, 0, 1, 0, 1, 0,
         1, 0, 0, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
         0, 1, 0, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
         1, 1, 0, 1, 1, 0, 0, 0, 0, 1, 0, 1, 0, 1, 0,
         0, 0, 1, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
         1, 0, 1, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
         0, 1, 1, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
         1, 1, 1, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
         1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
         0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
         1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
         0, 0, 1, 0, 0, 1, 0, 1, 0, 0, 1, 0, 1, 1, 1,
         1, 0, 1, 0, 0, 1, 0, 0, 1, 1, 0, 0, 1, 1, 1,
         0, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
         1, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
         0, 0, 0, 1, 0, 1, 0, 1, 0, 0, 1, 0, 1, 1, 1,
         1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
         0, 1, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
         1, 1, 0, 1, 0, 1, 0, 0, 1, 1, 0, 0, 1, 1, 1,
         0, 0, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
         1, 0, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
         0, 1, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
         1, 1, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
         0, 0, 0, 0, 1, 1, 0, 0, 0, 0, 0, 0, 1, 1, 0,
         1, 0, 0, 0, 1, 1, 1, 0, 0, 0, 0, 1, 1, 1, 1,
         0, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 1, 1, 1, 0,
         1, 1, 0, 0, 1, 1, 1, 0, 0, 0, 0, 1, 1, 1, 1,
         0, 0, 1, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
         1, 0, 1, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
         0, 1, 1, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
         1, 1, 1, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
         0, 0, 0, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
         1, 0, 0, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
         0, 1, 0, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
         1, 1, 0, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
         0, 0, 1, 1, 1, 0, 0, 1, 0, 0, 0, 0, 1, 1, 0,
         1, 0, 1, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
         0, 1, 1, 1, 1, 0, 0, 0, 0, 1, 0, 0, 1, 1, 0,
         1, 1, 1, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0

    ]);

    array[0..7,0..num_cols_last_table_lbct-1] of 0..1: last_table_lbct =
         array2d(0..7,0..num_cols_last_table_lbct-1,
      [
        0, 0, 0, 1, 0, 0, 1, 0, 1, 1, 0,
        1, 0, 0, 0, 1, 1, 0, 1, 0, 0, 1,
        0, 1, 0, 0, 1, 1, 0, 1, 0, 0, 1,
        1, 1, 0, 1, 0, 0, 1, 0, 1, 1, 0,
        0, 0, 1, 0, 1, 1, 0, 1, 0, 0, 1,
        1, 0, 1, 1, 0, 0, 1, 0, 1, 1, 0,
        0, 1, 1, 1, 0, 0, 1, 0, 1, 1, 0,
        1, 1, 1, 0, 1, 1, 0, 1, 0, 0, 1

      ]);


    predicate only_large_switch_lbct_enum(
      array[int] of var 0..1: d_l,
      array[int] of var 0..1:d_r,
      array[int] of var 0..1: n_l,
      array[int] of var 0..1:n_r,
      array[int] of var 0..1:n_ll,
      int: half_num,
      int: branch_size,
    ) =
        let {
            array[0..branch_size - 1, 0..7] of var bool: dp ,
            array[0..branch_size - 2] of var bool: is_half ;
            array[0..branch_size-2, 0..63] of var bool: matrix;
            array[0..branch_size-2, 0..7] of var bool: half_size_0;
            array[0..branch_size-2, 0..7] of var bool: half_size_1;
            array[0..branch_size-2] of var bool: if_enforced;
            array[0..branch_size-2, 0..7] of var bool: enforced_literals;
            array[0..branch_size-2, 0..63] of var bool: literals;
            array[0..7] of var bool: last_literals;
            array[0..10] of var bool: is_valid;
        } in
        (sum(is_half) <= half_num) /\
        (dp[0, 0] == true) /\
        (dp[0, 1] == false) /\
        (dp[0, 2] == false) /\
        (dp[0, 3] == false) /\
        (dp[0, 4] == false) /\
        (dp[0, 5] == false) /\
        (dp[0, 6] == false) /\
        (dp[0, 7] == false) /\
        forall(i in 0..branch_size-2) (
            forall(cn in 0..7) (
                 let {
                    array[0..14] of var 0..1: column = array1d(0..14, [d_l[i], d_r[i], n_l[i], n_r[i], n_ll[i], matrix[i, 0*8+cn], matrix[i, 1*8+cn], matrix[i, 2*8+cn], matrix[i, 3*8+cn], matrix[i, 4*8+cn], matrix[i, 5*8+cn], matrix[i, 6*8+cn], matrix[i, 7*8+cn], half_size_0[i, cn], half_size_1[i, cn]])
                } in
                bv_assign_lbct(column, cn)
            ) /\
            (
                dp[i + 1, 0] \/ dp[i + 1, 1] \/ dp[i + 1, 2] \/ dp[i + 1, 3] \/ dp[i + 1, 4] \/ dp[i + 1, 5] \/ dp[i + 1, 6] \/ dp[i + 1, 7]
            ) /\
            (if_enforced[i] == not(is_half[i])) /\
            forall(j in 0..7) (
                (not(if_enforced[i]) \/ not(dp[i,j]) \/ matrix[i, j*8+j]) /\
                (not(if_enforced[i]) \/ not(dp[i,j]) \/ dp[i+1,j]) /\
                sum([not(if_enforced[i]), not(dp[i,j]), matrix[i, j * 8 + j]]) >= 1 /\
                sum([not(if_enforced[i]), not(dp[i,j]), dp[i + 1,j]]) >= 1
            ) /\
            forall(j in 0..7) (
                (enforced_literals[i,j] -> (not(matrix[i,j * 8 + j]) /\ dp[i,j])) /\
                (not(enforced_literals[i,j]) -> (matrix[i,j * 8 + j] \/ not(dp[i,j])))
            ) /\
            (
                if_enforced[i] \/ enforced_literals[i,0] \/ enforced_literals[i,1] \/ enforced_literals[i,2] \/ enforced_literals[i,3] \/ enforced_literals[i,4] \/ enforced_literals[i,5] \/ enforced_literals[i,6] \/ enforced_literals[i,7]
            ) /\
            forall(r in 0..7) (
                forall(cc in 0..7) (
                    (literals[i, r * 8 + cc] -> (matrix[i, r * 8 + cc] /\ dp[i, cc])) /\
                    (not(literals[i, r * 8 + cc]) -> (not(matrix[i,r * 8 + cc]) \/ not(dp[i,cc]))) /\
                    (matrix[i,r * 8 + cc] >=  literals[i,r * 8 + cc]) /\
                    (dp[i,cc] >=           literals[i,r * 8 + cc])  /\
                    sum([ literals[i, r * 8 + cc], true ]) >= sum([ matrix[i, r * 8 + cc], dp[i,cc] ])
                ) /\
                (
                    dp[i + 1,r] -> (literals[i,r * 8 + 0] \/ literals[i,r * 8 + 1] \/ literals[i,r * 8 + 2] \/ literals[i,r * 8 + 3] \/ literals[i,r * 8 + 4] \/ literals[i,r * 8 + 5] \/ literals[i,r * 8 + 6] \/ literals[i,r * 8 + 7])
                ) /\
                (
                    not(dp[i + 1,r]) -> (not(literals[i,r * 8 + 0]) /\ not(literals[i,r * 8 + 1]) /\ not(literals[i,r * 8 + 2]) /\ not(literals[i,r * 8 + 3]) /\ not(literals[i,r * 8 + 4]) /\ not(literals[i,r * 8 + 5]) /\ not(literals[i,r * 8 + 6]) /\ not(literals[i,r * 8 + 7]))
                ) /\
                forall(li in 0..7) (
                    dp[i + 1,r] >= literals[i, r * 8 + li]
                ) /\
                (
                    sum([ literals[i,r * 8 + 0], literals[i,r * 8 + 1], literals[i,r * 8 + 2], literals[i,r * 8 + 3], literals[i,r * 8 + 4], literals[i,r * 8 + 5], literals[i,r * 8 + 6], literals[i,r * 8 + 7] ]) >= dp[i + 1,r]
                )
            )
        ) /\
        (
            is_valid[0] == n_l[branch_size - 1] /\
            is_valid[1] == n_r[branch_size - 1] /\
            is_valid[2] == n_ll[branch_size -1]
        ) /\
            (bv_assign_last_table_lbct(is_valid))
        /\
        forall(i in 0..7) (
            (
                last_literals[i] -> (dp[branch_size-1,i] /\ is_valid[3 + i])
            ) /\
            (
                not(last_literals[i]) -> (not(dp[branch_size-1,i]) \/ not(is_valid[3 + i]))
            )
        ) /\
        (
            last_literals[0] \/ last_literals[1] \/ last_literals[2] \/ last_literals[3] \/ last_literals[4] \/ last_literals[5] \/ last_literals[6] \/ last_literals[7]
        );

        predicate bv_assign_lbct(array[0..num_cols_lbct-1] of var 0..1: column, int: index) =
        let {
            array[int] of set of int: indices = [index..index, 0..num_rows_lbct-1, 0..num_cols_lbct-1];
            array[int,int] of int: extracted_from_table = slice_2d(lbct_table, indices, 0..num_rows_lbct-1, 0..num_cols_lbct-1);
        } in
        table(column, extracted_from_table);

        predicate bv_assign_last_table_lbct(
            array[0..num_cols_last_table_lbct-1] of var bool: is_valid
        ) =  table(is_valid, last_table_lbct);


    array[0..31, 0..7, 0..7] of 0..4: tables_lbct = array3d(0..31, 0..7, 0..7,
[
 4, 0, 0, 0, 0, 2, 2, 0,
 0, 0, 0, 0, 0, 0, 0, 0,
 0, 0, 0, 0, 0, 0, 0, 0,
 0, 0, 0, 0, 0, 0, 0, 0,
 0, 0, 0, 0, 0, 0, 0, 0,
 0, 0, 0, 0, 0, 2, 0, 0,
 0, 0, 0, 0, 0, 0, 2, 0,
 0, 0, 0, 0, 0, 0, 0, 0,


 2, 0, 0, 2, 0, 0, 2, 0,
 0, 0, 0, 0, 0, 0, 0, 0,
 0, 0, 0, 0, 0, 0, 0, 0,
 0, 0, 0, 2, 0, 0, 0, 0,
 0, 0, 0, 0, 0, 0, 0, 0,
 0, 0, 0, 0, 0, 0, 0, 0,
 2, 0, 0, 0, 0, 0, 2, 0,
 0, 0, 0, 0, 0, 0, 0, 0,


 2, 0, 0, 0, 0, 0, 2, 0,
 0, 0, 0, 0, 0, 0, 0, 0,
 0, 0, 0, 0, 0, 0, 0, 0,
 0, 0, 0, 0, 0, 0, 0, 0,
 0, 0, 0, 0, 0, 0, 0, 0,
 0, 0, 0, 0, 0, 2, 0, 0,
 2, 0, 0, 0, 0, 2, 2, 0,
 0, 0, 0, 0, 0, 0, 0, 0,


 2, 0, 0, 0, 0, 0, 0, 0,
 0, 0, 0, 0, 0, 0, 0, 0,
 0, 0, 0, 0, 0, 0, 0, 0,
 0, 0, 0, 2, 0, 0, 0, 0,
 0, 0, 0, 0, 0, 0, 0, 0,
 0, 0, 0, 0, 0, 0, 0, 0,
 2, 0, 0, 2, 0, 0, 4, 0,
 0, 0, 0, 0, 0, 0, 0, 0,


 0, 0, 2, 0, 2, 0, 0, 1,
 0, 0, 0, 0, 0, 0, 0, 0,
 0, 0, 2, 0, 0, 0, 0, 1,
 0, 0, 0, 0, 0, 0, 0, 0,
 0, 0, 0, 0, 2, 0, 0, 0,
 0, 0, 0, 0, 0, 0, 0, 1,
 0, 0, 0, 0, 0, 0, 0, 0,
 0, 0, 0, 0, 0, 0, 0, 1,


 0, 0, 0, 0, 0, 0, 0, 1,
 0, 0, 0, 0, 0, 0, 0, 0,
 0, 0, 0, 0, 0, 0, 0, 0,
 0, 0, 0, 0, 0, 0, 0, 1,
 0, 0, 0, 0, 0, 0, 0, 1,
 0, 0, 0, 0, 0, 0, 0, 0,
 0, 0, 0, 0, 0, 0, 0, 0,
 0, 0, 0, 0, 0, 0, 0, 1,


 0, 0, 0, 0, 0, 0, 0, 0,
 0, 1, 0, 0, 0, 0, 0, 0,
 0, 1, 0, 0, 0, 0, 0, 0,
 0, 0, 0, 0, 0, 0, 0, 0,
 0, 0, 0, 0, 0, 0, 0, 0,
 0, 1, 0, 0, 0, 0, 0, 0,
 0, 1, 0, 0, 0, 0, 0, 0,
 0, 0, 0, 0, 0, 0, 0, 0,


 0, 0, 0, 0, 0, 0, 0, 0,
 0, 1, 0, 0, 0, 0, 0, 0,
 0, 0, 2, 0, 0, 0, 0, 0,
 0, 1, 0, 0, 0, 0, 0, 0,
 0, 1, 0, 0, 2, 0, 0, 0,
 0, 0, 0, 0, 0, 0, 0, 0,
 0, 1, 2, 0, 2, 0, 0, 0,
 0, 0, 0, 0, 0, 0, 0, 0,


 0, 0, 2, 0, 0, 0, 0, 1,
 0, 1, 0, 0, 0, 0, 0, 0,
 0, 1, 2, 0, 0, 0, 0, 1,
 0, 0, 0, 0, 0, 0, 0, 0,
 0, 0, 0, 0, 0, 0, 0, 0,
 0, 1, 0, 0, 0, 0, 0, 1,
 0, 1, 0, 0, 0, 0, 0, 0,
 0, 0, 0, 0, 0, 0, 0, 1,


 0, 0, 0, 0, 0, 0, 0, 0,
 0, 0, 0, 0, 0, 0, 0, 0,
 0, 0, 2, 0, 0, 0, 0, 0,
 0, 0, 0, 0, 0, 0, 0, 0,
 0, 0, 0, 0, 0, 0, 0, 0,
 0, 0, 0, 0, 0, 0, 0, 0,
 0, 0, 2, 0, 0, 0, 0, 0,
 0, 0, 0, 0, 0, 0, 0, 0,


 0, 0, 0, 0, 2, 0, 0, 0,
 0, 0, 0, 0, 0, 0, 0, 0,
 0, 0, 0, 0, 0, 0, 0, 0,
 0, 0, 0, 0, 0, 0, 0, 0,
 0, 0, 0, 0, 2, 0, 0, 0,
 0, 0, 0, 0, 0, 0, 0, 0,
 0, 0, 0, 0, 0, 0, 0, 0,
 0, 0, 0, 0, 0, 0, 0, 0,


 0, 0, 0, 0, 0, 0, 0, 1,
 0, 1, 0, 0, 0, 0, 0, 0,
 0, 0, 0, 0, 0, 0, 0, 0,
 0, 1, 0, 0, 0, 0, 0, 1,
 0, 1, 0, 0, 2, 0, 0, 1,
 0, 0, 0, 0, 0, 0, 0, 0,
 0, 1, 0, 0, 2, 0, 0, 0,
 0, 0, 0, 0, 0, 0, 0, 1,


 2, 0, 0, 0, 0, 0, 0, 0,
 0, 0, 0, 0, 0, 0, 0, 0,
 2, 0, 0, 1, 0, 2, 0, 0,
 0, 0, 0, 1, 0, 0, 0, 0,
 0, 0, 0, 1, 0, 0, 0, 0,
 0, 0, 0, 1, 0, 2, 0, 0,
 0, 0, 0, 0, 0, 0, 0, 0,
 0, 0, 0, 0, 0, 0, 0, 0,


 0, 0, 0, 0, 0, 0, 0, 0,
 0, 0, 0, 0, 0, 0, 0, 0,
 0, 0, 0, 2, 0, 1, 2, 0,
 0, 0, 0, 2, 0, 1, 0, 0,
 0, 0, 0, 0, 0, 1, 0, 0,
 0, 0, 0, 0, 0, 1, 0, 0,
 0, 0, 0, 0, 0, 0, 2, 0,
 0, 0, 0, 0, 0, 0, 0, 0,


 2, 0, 0, 0, 0, 0, 0, 0,
 0, 0, 0, 0, 0, 0, 0, 0,
 0, 0, 0, 1, 0, 0, 0, 0,
 0, 0, 0, 1, 0, 0, 0, 0,
 2, 0, 0, 1, 0, 2, 0, 0,
 0, 0, 0, 1, 0, 2, 0, 0,
 0, 0, 0, 0, 0, 0, 0, 0,
 0, 0, 0, 0, 0, 0, 0, 0,


 0, 0, 0, 0, 0, 0, 0, 0,
 0, 0, 0, 0, 0, 0, 0, 0,
 0, 0, 0, 0, 0, 1, 0, 0,
 0, 0, 0, 2, 0, 1, 0, 0,
 0, 0, 0, 2, 0, 1, 2, 0,
 0, 0, 0, 0, 0, 1, 0, 0,
 0, 0, 0, 0, 0, 0, 2, 0,
 0, 0, 0, 0, 0, 0, 0, 0,


 0, 1, 2, 0, 0, 0, 0, 2,
 0, 1, 0, 0, 0, 0, 0, 0,
 0, 0, 2, 0, 0, 0, 0, 0,
 0, 0, 0, 0, 0, 0, 0, 0,
 0, 0, 0, 0, 0, 0, 0, 0,
 0, 0, 0, 0, 0, 0, 0, 0,
 0, 1, 0, 0, 0, 0, 0, 0,
 0, 1, 0, 0, 0, 0, 0, 2,


 0, 2, 0, 0, 2, 0, 0, 1,
 0, 2, 0, 0, 0, 0, 0, 1,
 0, 0, 0, 0, 0, 0, 0, 0,
 0, 0, 0, 0, 0, 0, 0, 0,
 0, 0, 0, 0, 2, 0, 0, 0,
 0, 0, 0, 0, 0, 0, 0, 0,
 0, 0, 0, 0, 0, 0, 0, 1,
 0, 0, 0, 0, 0, 0, 0, 1,


 0, 1, 0, 0, 0, 0, 0, 0,
 0, 1, 0, 0, 0, 0, 0, 0,
 0, 0, 2, 0, 0, 0, 0, 0,
 0, 0, 0, 0, 0, 0, 0, 0,
 0, 0, 0, 0, 0, 0, 0, 0,
 0, 0, 0, 0, 0, 0, 0, 0,
 0, 1, 2, 0, 0, 0, 0, 2,
 0, 1, 0, 0, 0, 0, 0, 2,


 0, 0, 0, 0, 0, 0, 0, 1,
 0, 2, 0, 0, 0, 0, 0, 1,
 0, 0, 0, 0, 0, 0, 0, 0,
 0, 0, 0, 0, 0, 0, 0, 0,
 0, 0, 0, 0, 2, 0, 0, 0,
 0, 0, 0, 0, 0, 0, 0, 0,
 0, 2, 0, 0, 2, 0, 0, 1,
 0, 0, 0, 0, 0, 0, 0, 1,


 2, 0, 0, 1, 0, 1, 0, 0,
 0, 0, 0, 0, 0, 0, 0, 0,
 2, 0, 0, 0, 0, 1, 0, 0,
 0, 0, 0, 1, 0, 0, 0, 0,
 0, 0, 0, 1, 0, 0, 0, 0,
 0, 0, 0, 0, 0, 1, 0, 0,
 0, 0, 0, 0, 0, 0, 0, 0,
 0, 0, 0, 1, 0, 1, 0, 0,


 2, 0, 0, 0, 0, 0, 0, 0,
 0, 0, 0, 0, 0, 0, 0, 0,
 0, 0, 0, 0, 0, 0, 0, 0,
 0, 0, 0, 0, 0, 0, 0, 0,
 2, 0, 0, 0, 0, 0, 0, 0,
 0, 0, 0, 0, 0, 0, 0, 0,
 0, 0, 0, 0, 0, 0, 0, 0,
 0, 0, 0, 0, 0, 0, 0, 0,


 0, 0, 0, 0, 0, 0, 0, 0,
 0, 0, 0, 0, 0, 0, 0, 0,
 0, 0, 0, 0, 0, 0, 2, 0,
 0, 0, 0, 0, 0, 0, 0, 0,
 0, 0, 0, 0, 0, 0, 0, 0,
 0, 0, 0, 0, 0, 0, 0, 0,
 0, 0, 0, 0, 0, 0, 2, 0,
 0, 0, 0, 0, 0, 0, 0, 0,


 0, 0, 0, 0, 0, 0, 0, 0,
 0, 0, 0, 1, 0, 1, 0, 0,
 0, 0, 0, 0, 0, 1, 0, 0,
 0, 0, 0, 1, 0, 0, 0, 0,
 0, 0, 0, 1, 0, 0, 2, 0,
 0, 0, 0, 0, 0, 1, 0, 0,
 0, 0, 0, 1, 0, 1, 2, 0,
 0, 0, 0, 0, 0, 0, 0, 0,


 2, 0, 0, 0, 0, 1, 0, 0,
 0, 0, 0, 0, 0, 0, 0, 0,
 2, 0, 0, 0, 0, 1, 2, 0,
 0, 0, 0, 0, 0, 0, 0, 0,
 0, 0, 0, 0, 0, 0, 0, 0,
 0, 0, 0, 0, 0, 1, 0, 0,
 0, 0, 0, 0, 0, 0, 2, 0,
 0, 0, 0, 0, 0, 1, 0, 0,


 0, 0, 0, 0, 0, 0, 0, 0,
 0, 0, 0, 0, 0, 1, 0, 0,
 0, 0, 0, 0, 0, 1, 0, 0,
 0, 0, 0, 0, 0, 0, 0, 0,
 0, 0, 0, 0, 0, 0, 0, 0,
 0, 0, 0, 0, 0, 1, 0, 0,
 0, 0, 0, 0, 0, 1, 0, 0,
 0, 0, 0, 0, 0, 0, 0, 0,


 0, 0, 0, 1, 0, 0, 0, 0,
 0, 0, 0, 0, 0, 0, 0, 0,
 0, 0, 0, 0, 0, 0, 0, 0,
 0, 0, 0, 1, 0, 0, 0, 0,
 0, 0, 0, 1, 0, 0, 0, 0,
 0, 0, 0, 0, 0, 0, 0, 0,
 0, 0, 0, 0, 0, 0, 0, 0,
 0, 0, 0, 1, 0, 0, 0, 0,


 2, 0, 0, 0, 0, 0, 0, 0,
 0, 0, 0, 1, 0, 0, 0, 0,
 0, 0, 0, 0, 0, 0, 0, 0,
 0, 0, 0, 1, 0, 0, 0, 0,
 2, 0, 0, 1, 0, 0, 2, 0,
 0, 0, 0, 0, 0, 0, 0, 0,
 0, 0, 0, 1, 0, 0, 2, 0,
 0, 0, 0, 0, 0, 0, 0, 0,


 0, 0, 0, 0, 0, 0, 0, 0,
 0, 0, 0, 0, 0, 0, 0, 0,
 0, 0, 4, 0, 2, 0, 0, 2,
 0, 0, 0, 0, 0, 0, 0, 0,
 0, 0, 0, 0, 2, 0, 0, 0,
 0, 0, 0, 0, 0, 0, 0, 0,
 0, 0, 0, 0, 0, 0, 0, 0,
 0, 0, 0, 0, 0, 0, 0, 2,


 0, 0, 0, 0, 0, 0, 0, 0,
 0, 2, 0, 0, 0, 0, 0, 0,
 0, 2, 2, 0, 2, 0, 0, 0,
 0, 0, 0, 0, 0, 0, 0, 0,
 0, 0, 2, 0, 2, 0, 0, 0,
 0, 0, 0, 0, 0, 0, 0, 0,
 0, 0, 0, 0, 0, 0, 0, 0,
 0, 0, 0, 0, 0, 0, 0, 0,


 0, 0, 0, 0, 0, 0, 0, 0,
 0, 0, 0, 0, 0, 0, 0, 0,
 0, 0, 2, 0, 2, 0, 0, 0,
 0, 0, 0, 0, 0, 0, 0, 0,
 0, 0, 2, 0, 2, 0, 0, 2,
 0, 0, 0, 0, 0, 0, 0, 0,
 0, 0, 0, 0, 0, 0, 0, 0,
 0, 0, 0, 0, 0, 0, 0, 2,


 0, 0, 0, 0, 0, 0, 0, 0,
 0, 2, 0, 0, 0, 0, 0, 0,
 0, 0, 2, 0, 0, 0, 0, 0,
 0, 0, 0, 0, 0, 0, 0, 0,
 0, 2, 2, 0, 4, 0, 0, 0,
 0, 0, 0, 0, 0, 0, 0, 0,
 0, 0, 0, 0, 0, 0, 0, 0,
 0, 0, 0, 0, 0, 0, 0, 0]);

array[0..7,0..1] of 0..1: valid_state_lbct = array2d(0..7,0..1,
[
0,0,%lsb is the first one, msb the last one
1,0,
1,0,
0,0,
1,0,
0,0,
0,0,
1,0
]);

predicate lbct_compute(
    array[0..15] of var 0..1: d_l,
    array[0..15] of var 0..1: d_r,
    array[0..15] of var 0..1: n_l,
    array[0..15] of var 0..1: n_r,
    array[0..15] of var 0..1: n_ll,
    int: branch_size,
    var 0..3200: lbct_minus_log_2
) =
let {
    array[1..branch_size-1,0..7] of var 0.0..1.0: dp_lbct;
    array[1..branch_size-1] of var 0..31: tmp0;
    var 0.0..1.0: lbct_value;
} in
(
    (
        tmp0[1] == n_ll[branch_size-1]*16 + n_r[branch_size-1]*8 + n_l[branch_size-1]*4 + d_r[branch_size-1]*2 + d_l[branch_size-1]
    ) /\
    forall(j in 0..7)(
        dp_lbct[1,j] == int2float(tables_lbct[tmp0[1],j,0]) / 4.0
    ) /\
    forall(i in 2..branch_size-1)(
        tmp0[i] == n_ll[branch_size-i]*16 + n_r[branch_size-i]*8 + n_l[branch_size-i]*4 + d_r[branch_size-i]*2 + d_l[branch_size-i]
    ) /\
    forall(i in 2..branch_size-1, j in 0..7)(
            dp_lbct[i,j] == sum(k in 0..7)(
                 dp_lbct[i-1,k] * int2float(tables_lbct[tmp0[i],j,k])
            ) / 4.0
    ) /\
    (
        lbct_value == sum(state in 0..7)(
                                        if ((valid_state_lbct[state,0] + valid_state_lbct[state,1] + n_ll[0] + n_r[0] + n_l[0]) mod 2 == 0)
                                            then dp_lbct[branch_size-1,state]
                                        else
                                            0
                                        endif
        )
    ) /\
    (
        approx_prob_log(lbct_value,lbct_minus_log_2)
    )
);

predicate approx_prob_log(
    var 0.0..1.0: prob,
    var 0..3200: minus_log2_prob
) = minus_log2_prob = (
        if prob >= 0.5 then ceil((2 - 2.0 * prob) * 100)
        elseif prob >= 0.25 then ceil((3 - 4.0 * prob) * 100)
        elseif prob >= 0.125 then ceil((4 - 8.0 * prob) * 100)
        elseif prob >= 0.0625 then ceil((5 - 16.0 * prob) * 100)
        elseif prob >= 0.03125 then ceil((6 - 32.0 * prob) * 100)
        elseif prob >= 0.015625 then ceil((7 - 64.0 * prob) * 100)
        elseif prob >= 0.0078125 then ceil((8 - 128.0 * prob) * 100)
        elseif prob >= 0.00390625 then ceil((9 - 256.0 * prob) * 100)
        elseif prob >= 0.001953125 then ceil((10 - 512.0 * prob) * 100)
        elseif prob >= 0.0009765625 then ceil((11 - 1024.0 * prob) * 100)
        elseif prob >= 0.00048828125 then ceil((12 - 2048.0 * prob) * 100)
        elseif prob >= 0.000244140625 then ceil((13 - 4096.0 * prob) * 100)
        elseif prob >= 0.0001220703125 then ceil((14 - 8192.0 * prob) * 100)
        elseif prob >= 6.103515625e-05 then ceil((15 - 16384.0 * prob) * 100)
        elseif prob >= 3.0517578125e-05 then ceil((16 - 32768.0 * prob) * 100)
        elseif prob >= 1.52587890625e-05 then ceil((17 - 65536.0 * prob) * 100)
        elseif prob >= 7.62939453125e-06 then ceil((18 - 131072.0 * prob) * 100)
        elseif prob >= 3.814697265625e-06 then ceil((19 - 262144.0 * prob) * 100)
        elseif prob >= 1.9073486328125e-06 then ceil((20 - 524288.0 * prob) * 100)
        elseif prob >= 9.5367431640625e-07 then ceil((21 - 1048576.0 * prob) * 100)
        elseif prob >= 4.76837158203125e-07 then 2100
        elseif prob >= 2.384185791015625e-07 then 2200
        elseif prob >= 1.1920928955078125e-07 then 2300
        elseif prob >= 5.9604644775390625e-08 then 2400
        elseif prob >= 2.9802322387695312e-08 then 2500
        elseif prob >= 1.4901161193847656e-08 then 2600
        elseif prob >= 7.4505805969238281e-09 then 2700
        elseif prob >= 3.7252902984619141e-09 then 2800
        elseif prob >= 1.862645149230957e-09 then 2900
        elseif prob >= 9.3132257461547852e-10 then 3000
        elseif prob >= 4.6566128730773926e-10 then 3100
        elseif prob >= 2.3283064365386963e-10 then 3200
        else 3200 endif
);

constraint sum(upper_key) = 0;
constraint sum(upper_xor_1_5) = 0;
constraint sum(upper_xor_2_5) = 0;
constraint sum(upper_xor_3_5) = 0;
constraint sum(upper_xor_4_5) = 0;
constraint sum(upper_xor_5_5) = 0;
constraint sum(lower_key) = 0;
constraint sum(lower_xor_4_5) = 0;
constraint sum(lower_xor_5_5) = 0;
constraint sum(lower_xor_6_5) = 0;
constraint sum(lower_xor_7_5) = 0;
constraint sum(lower_xor_8_5) = 0;
constraint sum(lower_xor_9_5) = 0;
constraint sum(lower_cipher_output_9_12) > 0;
constraint sum(upper_plaintext) > 0;
solve minimize weight;

output ["upper_plaintext = " ++ show(upper_plaintext) ++ "\n"
    ++ "upper_key = " ++ show(upper_key) ++ "\n"
    ++ "upper_xor_1_5 = " ++ show(upper_xor_1_5) ++ "\n"
    ++ "upper_xor_2_5 = " ++ show(upper_xor_2_5) ++ "\n"
    ++ "upper_xor_3_5 = " ++ show(upper_xor_3_5) ++ "\n"
    ++ "upper_xor_4_5 = " ++ show(upper_xor_4_5) ++ "\n"
    ++ "upper_xor_5_5 = " ++ show(upper_xor_5_5) ++ "\n"
    ++ "lower_intermediate_output_3_12 = " ++ show(lower_intermediate_output_3_12) ++ "\n"
    ++ "lower_key = " ++ show(lower_key) ++ "\n"
    ++ "lower_xor_4_5 = " ++ show(lower_xor_4_5) ++ "\n"
    ++ "lower_xor_5_5 = " ++ show(lower_xor_5_5) ++ "\n"
    ++ "lower_xor_6_5 = " ++ show(lower_xor_6_5) ++ "\n"
    ++ "lower_xor_7_5 = " ++ show(lower_xor_7_5) ++ "\n"
    ++ "lower_xor_8_5 = " ++ show(lower_xor_8_5) ++ "\n"
    ++ "lower_xor_9_5 = " ++ show(lower_xor_9_5) ++ "\n"
    ++ "upper_rot_0_0 = " ++ show(upper_rot_0_0) ++ "\n"
    ++ "upper_modadd_0_1 = " ++ show(upper_modadd_0_1) ++ "\n"
    ++ "upper_xor_0_2 = " ++ show(upper_xor_0_2) ++ "\n"
    ++ "upper_rot_0_3 = " ++ show(upper_rot_0_3) ++ "\n"
    ++ "upper_xor_0_4 = " ++ show(upper_xor_0_4) ++ "\n"
    ++ "upper_intermediate_output_0_6 = " ++ show(upper_intermediate_output_0_6) ++ "\n"
    ++ "upper_rot_1_6 = " ++ show(upper_rot_1_6) ++ "\n"
    ++ "upper_modadd_1_7 = " ++ show(upper_modadd_1_7) ++ "\n"
    ++ "upper_xor_1_8 = " ++ show(upper_xor_1_8) ++ "\n"
    ++ "upper_rot_1_9 = " ++ show(upper_rot_1_9) ++ "\n"
    ++ "upper_xor_1_10 = " ++ show(upper_xor_1_10) ++ "\n"
    ++ "upper_intermediate_output_1_12 = " ++ show(upper_intermediate_output_1_12) ++ "\n"
    ++ "upper_rot_2_6 = " ++ show(upper_rot_2_6) ++ "\n"
    ++ "upper_modadd_2_7 = " ++ show(upper_modadd_2_7) ++ "\n"
    ++ "upper_xor_2_8 = " ++ show(upper_xor_2_8) ++ "\n"
    ++ "upper_rot_2_9 = " ++ show(upper_rot_2_9) ++ "\n"
    ++ "upper_xor_2_10 = " ++ show(upper_xor_2_10) ++ "\n"
    ++ "upper_intermediate_output_2_12 = " ++ show(upper_intermediate_output_2_12) ++ "\n"
    ++ "upper_rot_3_6 = " ++ show(upper_rot_3_6) ++ "\n"
    ++ "upper_modadd_3_7 = " ++ show(upper_modadd_3_7) ++ "\n"
    ++ "upper_xor_3_8 = " ++ show(upper_xor_3_8) ++ "\n"
    ++ "upper_rot_3_9 = " ++ show(upper_rot_3_9) ++ "\n"
    ++ "upper_xor_3_10 = " ++ show(upper_xor_3_10) ++ "\n"
    ++ "upper_intermediate_output_3_12 = " ++ show(upper_intermediate_output_3_12) ++ "\n"
    ++ "upper_rot_4_6 = " ++ show(upper_rot_4_6) ++ "\n"
    ++ "upper_modadd_4_7 = " ++ show(upper_modadd_4_7) ++ "\n"
    ++ "upper_xor_4_8 = " ++ show(upper_xor_4_8) ++ "\n"
    ++ "upper_rot_4_9 = " ++ show(upper_rot_4_9) ++ "\n"
    ++ "upper_xor_4_10 = " ++ show(upper_xor_4_10) ++ "\n"
    ++ "upper_intermediate_output_4_12 = " ++ show(upper_intermediate_output_4_12) ++ "\n"
    ++ "lower_rot_4_6 = " ++ show(lower_rot_4_6) ++ "\n"
    ++ "lower_modadd_4_7 = " ++ show(lower_modadd_4_7) ++ "\n"
    ++ "lower_xor_4_8 = " ++ show(lower_xor_4_8) ++ "\n"
    ++ "lower_rot_4_9 = " ++ show(lower_rot_4_9) ++ "\n"
    ++ "lower_xor_4_10 = " ++ show(lower_xor_4_10) ++ "\n"
    ++ "lower_intermediate_output_4_12 = " ++ show(lower_intermediate_output_4_12) ++ "\n"
    ++ "upper_rot_5_6 = " ++ show(upper_rot_5_6) ++ "\n"
    ++ "upper_modadd_5_7 = " ++ show(upper_modadd_5_7) ++ "\n"
    ++ "upper_xor_5_8 = " ++ show(upper_xor_5_8) ++ "\n"
    ++ "upper_rot_5_9 = " ++ show(upper_rot_5_9) ++ "\n"
    ++ "upper_xor_5_10 = " ++ show(upper_xor_5_10) ++ "\n"
    ++ "upper_intermediate_output_5_12 = " ++ show(upper_intermediate_output_5_12) ++ "\n"
    ++ "lower_rot_5_6 = " ++ show(lower_rot_5_6) ++ "\n"
    ++ "lower_modadd_5_7 = " ++ show(lower_modadd_5_7) ++ "\n"
    ++ "lower_xor_5_8 = " ++ show(lower_xor_5_8) ++ "\n"
    ++ "lower_rot_5_9 = " ++ show(lower_rot_5_9) ++ "\n"
    ++ "lower_xor_5_10 = " ++ show(lower_xor_5_10) ++ "\n"
    ++ "lower_intermediate_output_5_12 = " ++ show(lower_intermediate_output_5_12) ++ "\n"
    ++ "lower_rot_6_6 = " ++ show(lower_rot_6_6) ++ "\n"
    ++ "lower_modadd_6_7 = " ++ show(lower_modadd_6_7) ++ "\n"
    ++ "lower_xor_6_8 = " ++ show(lower_xor_6_8) ++ "\n"
    ++ "lower_rot_6_9 = " ++ show(lower_rot_6_9) ++ "\n"
    ++ "lower_xor_6_10 = " ++ show(lower_xor_6_10) ++ "\n"
    ++ "lower_intermediate_output_6_12 = " ++ show(lower_intermediate_output_6_12) ++ "\n"
    ++ "lower_rot_7_6 = " ++ show(lower_rot_7_6) ++ "\n"
    ++ "lower_modadd_7_7 = " ++ show(lower_modadd_7_7) ++ "\n"
    ++ "lower_xor_7_8 = " ++ show(lower_xor_7_8) ++ "\n"
    ++ "lower_rot_7_9 = " ++ show(lower_rot_7_9) ++ "\n"
    ++ "lower_xor_7_10 = " ++ show(lower_xor_7_10) ++ "\n"
    ++ "lower_intermediate_output_7_12 = " ++ show(lower_intermediate_output_7_12) ++ "\n"
    ++ "lower_rot_8_6 = " ++ show(lower_rot_8_6) ++ "\n"
    ++ "lower_modadd_8_7 = " ++ show(lower_modadd_8_7) ++ "\n"
    ++ "lower_xor_8_8 = " ++ show(lower_xor_8_8) ++ "\n"
    ++ "lower_rot_8_9 = " ++ show(lower_rot_8_9) ++ "\n"
    ++ "lower_xor_8_10 = " ++ show(lower_xor_8_10) ++ "\n"
    ++ "lower_intermediate_output_8_12 = " ++ show(lower_intermediate_output_8_12) ++ "\n"
    ++ "lower_rot_9_6 = " ++ show(lower_rot_9_6) ++ "\n"
    ++ "lower_modadd_9_7 = " ++ show(lower_modadd_9_7) ++ "\n"
    ++ "lower_xor_9_8 = " ++ show(lower_xor_9_8) ++ "\n"
    ++ "lower_rot_9_9 = " ++ show(lower_rot_9_9) ++ "\n"
    ++ "lower_xor_9_10 = " ++ show(lower_xor_9_10) ++ "\n"
    ++ "lower_cipher_output_9_12 = " ++ show(lower_cipher_output_9_12) ++ "\n"
    ++ "weight upper_modadd_0_1 = " ++ show((upper_p[0])/100) ++ "\n"
    ++ "weight upper_modadd_1_7 = " ++ show((upper_p[1])/100) ++ "\n"
    ++ "weight upper_modadd_2_7 = " ++ show((upper_p[2])/100) ++ "\n"
    ++ "weight upper_modadd_3_7 = " ++ show((upper_p[3])/100) ++ "\n"
    ++ "weight upper_modadd_4_7 = " ++ show((upper_p[4])/100) ++ "\n"
    ++ "weight lower_modadd_4_7 = " ++ show((lower_p[0])/100) ++ "\n"
    ++ "weight upper_modadd_5_7 = " ++ show((upper_p[5])/100) ++ "\n"
    ++ "weight lower_modadd_5_7 = " ++ show((lower_p[1])/100) ++ "\n"
    ++ "weight lower_modadd_6_7 = " ++ show((lower_p[2])/100) ++ "\n"
    ++ "weight lower_modadd_7_7 = " ++ show((lower_p[3])/100) ++ "\n"
    ++ "weight lower_modadd_8_7 = " ++ show((lower_p[4])/100) ++ "\n"
    ++ "weight lower_modadd_9_7 = " ++ show((lower_p[5])/100) ++ "\n"
    ++ "Upper weight = " ++ show(upper_weight/100) ++ "\n"
    ++ "Middle weight = " ++ show(middle_weight/100) ++ "\n"
    ++ "Lower weight = " ++ show(lower_weight/100) ++ "\n"
    ++ "Trail weight = " ++ show(weight/100) ++ "\n"];
