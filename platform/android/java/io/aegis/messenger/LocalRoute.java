package io.aegis.messenger;
import android.content.Context;

final class LocalRoute {
    static String describe(Context context){
        android.net.ConnectivityManager cm=context.getSystemService(android.net.ConnectivityManager.class);
        android.net.LinkProperties props=cm.getLinkProperties(cm.getActiveNetwork());
        StringBuilder endpoints=new StringBuilder();
        if(props!=null){
            for(android.net.LinkAddress addr:props.getLinkAddresses())endpoints.append(addr.getAddress().getHostAddress()).append(' ');
            for(android.net.RouteInfo route:props.getRoutes())if(route.isDefaultRoute()&&route.getGateway() instanceof java.net.Inet4Address)
                endpoints.append("gateway=").append(route.getGateway().getHostAddress()).append(' ');
        }
        return endpoints.toString();
    }
}
