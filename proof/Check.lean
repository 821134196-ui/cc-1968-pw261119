import StackMarket

open StackMarket

/-! Build-time audit: every headline theorem must exist and be axiom-clean. -/

#check StackMarket.reach_entry
#check StackMarket.reach_step
#check StackMarket.reach_depth_bound
#check StackMarket.reach_in_code
#check StackMarket.reach_ret_results
#check StackMarket.step_local_ok
#check StackMarket.reach_shape_agrees
#check StackMarket.no_certificate_on_shape_conflict

#print axioms StackMarket.reach_entry
#print axioms StackMarket.reach_step
#print axioms StackMarket.reach_depth_bound
#print axioms StackMarket.reach_in_code
#print axioms StackMarket.reach_ret_results
#print axioms StackMarket.step_local_ok
#print axioms StackMarket.reach_shape_agrees
#print axioms StackMarket.no_certificate_on_shape_conflict
