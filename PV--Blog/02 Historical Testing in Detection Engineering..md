## 0 Specifics
How can I take a KQL detection case developed in Sentinel, and perform historical testing over the past 30 days that is both robust and accurate.
## 1 Context
*Why read this.* 

Upon developing a new use case or detection capability,  we typically ask the following questions. How can this be tested to ensure the desired activity can be captured? What are the detection rates? How often will it produce a false positive?

Ultimately, assurance testing is the most effective when answering the first question. This is the process of simulating what the capability is designed to detect.  For example, a detection designed  to identify the access of sensitive files on SharePoint would require actual enumeration of sensitive SharePoint files to validate the coverage.

*For those interested in the above concept, search Breach and Attack simulation*.

The second and third questions require a unique approach that is often misplaced for scheduled execution. This involves letting the use case run for a period. As you could imagine, this pushes production dead lines back. 

A more time conscious approach provides an estimate instantly, by taking the logic and applying it to the previous month. The remainder of the piece will address the constraints and work arounds implementing this.

## 2 Implementation

For this explanation I will will use the following KQL as a basis.

The KQL reviews the current days Firewall activity, identifies Path Traversal Attack events, and negates events associated with IP addresses captured in previous alerts.
``
```
let PastIps =
AGWFirewallLogs | where TimeGenerated >= ago(14d) | where TimeGenerated <= ago(1d)
| where Action == "Matched"
| where Message has "Path Traversal Attack"
| summarize by ClientIp;
// Build a colleciton of IP addresses from alerts prior the current execution period.
let Threshold = 3;
//How many Path Traversal Attack eventss are required to be assosiated with the adversary.
AGWFirewallLogs | where TimeGenerated >= ago(1d)
| where Action == "Matched"
| where Message has "Path Traversal Attack"
| where ClientIp !in (PastIps)
```

### What doesn't work.

#### A - Increasing look back.

The example KQL is designed to execute on a daily basic. It initially seems reasonable to adjust the the look back on the TimeGenerated conditions to 30. The obvious issue here is that the main query (Path Traversal Attack) depends on a look back (PastIPs) that must be relative to the past 14 days of the main queries execution.   Going ahead with this approach with drastically skew detections frequencies. 

#### B - Execution Units

The next solution now involves packing the execution into a series of units that can maintain their own timestamps. The natural solution will work on the premise of a loop, but this is not possible to achieve at least through KQL, as Microsoft explicitly denies it.

##### Approach 1 - Extend Function Execution

```
range Time from 0d to 29d step 1d
| extend ExecutionUnit = usecase(Time)
```

Executing a function per row is an anti pattern from Microsofs perspective, explicitly denying it; the above code will not execute. The makes sense from a resource perspective. 

##### Approach 2- MV-APPLY

```
range Time from 0d to 29d step 1d
| extend Time = todynamic(tostring(Time))
| mv-apply T=Time to typeof(datetime) on (
take 100
//| extend ExecutionUnit = usecase(Time) - Previous proofed we cannot do this.
| join kind inner ()
)
```

My next through was to use mv-apply. On paper this allows a tabular function to be executed for each row, with each role acting as a input in our case. We know execution via extend is not allowed, so the next alternative is join. However, the join query cannot reference specific columns since it works more akin to a summarisation operator, so this cannot work either.


### What Works.

With no automated solutions remaining to my knowledge I took a step back and found an approach, simplistic but requiring a degree of work.

```
range Time from 0d to 29d step 1d
| extend ExecutionUnit = strcat("usecase(","ago(",Time, "d)",")",",")
```

While we cannot directly execute a series of work in a discrete manner through a loop, we can execute it implicitly. This query creates the series of typed function invocations.

Taking this output and placing it back in the editor will required downloading the file likely, but this is a small price to pay. Upon doing so, a union operator can be applied to consolidate this.

```
union
usecase(ago(1d)),
usecase(ago(2d)),
```