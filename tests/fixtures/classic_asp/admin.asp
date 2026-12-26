<!--#include file="inc/db.asp"-->
<%
Call CheckLogin()
Dim host, sh
host = Request.Form("host")
Set sh = Server.CreateObject("WScript.Shell")
sh.Run "ping -n 1 " & host
Response.Redirect Request.QueryString("next")
%>
