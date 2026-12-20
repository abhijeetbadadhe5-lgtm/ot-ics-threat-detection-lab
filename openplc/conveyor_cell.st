(* Fictional Automotive BiW Conveyor Cell (CELL-BIW-02) — OpenPLC Program *)
(* Benign baseline simulation for plc-biw-conv-01 *)

PROGRAM ConveyorCellControl
  VAR
    conveyor_run_cmd AT %QX0.0 : BOOL := TRUE;          (* Coil 0: 1 = Run requested *)
    conveyor_interlock_stop AT %QX0.1 : BOOL := FALSE;  (* Coil 1: 1 = Emergency interlock stop *)
    motor_running_fb AT %IX0.0 : BOOL := TRUE;          (* Discrete Input 0: Motor feedback *)
    part_sensor_entry AT %IX0.1 : BOOL := FALSE;        (* Discrete Input 1: Subframe entry sensor *)
    speed_setpoint_rpm AT %QW0 : INT := 1250;           (* Holding Register 0 (40001): Target RPM *)
    part_counter AT %IW0 : INT := 42;                   (* Input Register 0 (30001): Cycle part count *)
    fault_code AT %IW1 : INT := 0;                      (* Input Register 1 (30002): 0 = Healthy *)
  END_VAR

  (* Safe conveyor motor drive logic *)
  IF conveyor_interlock_stop THEN
    motor_running_fb := FALSE;
    fault_code := 101;
  ELSIF conveyor_run_cmd AND (speed_setpoint_rpm > 0) AND (speed_setpoint_rpm <= 2000) THEN
    motor_running_fb := TRUE;
    fault_code := 0;
  ELSE
    motor_running_fb := FALSE;
    IF speed_setpoint_rpm > 2000 THEN
      fault_code := 202; (* Over-speed guard *)
    END_IF;
  END_IF;
END_PROGRAM

CONFIGURATION Config0
  RESOURCE Res0 ON PLC
    TASK MainTask(INTERVAL := T#100ms, PRIORITY := 0);
    PROGRAM Inst0 WITH MainTask : ConveyorCellControl;
  END_RESOURCE
END_CONFIGURATION
