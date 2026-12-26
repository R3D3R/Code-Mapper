<!--#include file="inc/db.asp"-->
<html><body>
<%
Dim uid, who
uid = Request.QueryString("id")
who = GetUser(uid)
%>
<h1>Hello <%= who %></h1>
<a href="<%= Request("back") %>">back</a>
<p><%= Server.HTMLEncode(Request.Form("note")) %></p>
</body></html>
