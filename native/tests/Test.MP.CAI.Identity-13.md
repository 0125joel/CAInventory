A protected action ties an authentication context to a permission, so someone must first satisfy a Conditional Access policy before they can perform the action. Microsoft recommends this for the management of Conditional Access itself: whoever can change CA can turn off every other control, and that permission isn't tied to a role but to whoever holds it through whatever path. The check looks at whether the three management actions create, update, and delete are tied to a context.

**Review question:** Do you want to require extra verification before someone changes CA policy?

<!--- Results --->
%TestResult%
